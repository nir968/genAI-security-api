import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';

import { server } from '../test/server';
import { renderApp } from '../test/utils';

const textarea = () => screen.getByLabelText('Prompt') as HTMLTextAreaElement;
const result = () => screen.getByRole('region', { name: 'Result' });

async function inspectWith(body: Record<string, unknown>, status = 200) {
  server.use(http.post('/api/inspect', () => HttpResponse.json(body, { status })));
  const user = userEvent.setup();
  renderApp('/playground');
  await user.type(textarea(), 'anything');
  await user.click(screen.getByRole('button', { name: 'Inspect' }));
}

describe('Playground: who decided', () => {
  it('shows nothing about a decider with the default responses', async () => {
    const user = userEvent.setup();
    renderApp('/playground');
    await user.click(screen.getByRole('button', { name: 'Benign question' }));
    await user.click(screen.getByRole('button', { name: 'Inspect' }));
    await within(result()).findByText('Allow');
    expect(within(result()).queryByText(/Decided by/)).not.toBeInTheDocument();
  });

  it('shows "Decided by: rules" for an allowed prompt, with no reason', async () => {
    await inspectWith({
      status: 'Allowed',
      risk_score: 10,
      message: 'Prompt passed security checks successfully',
      decided_by: 'rules',
      arbitration_reason: null,
    });
    expect(await within(result()).findByText('Decided by: rules')).toBeInTheDocument();
    expect(within(result()).queryByText(/Reason:/)).not.toBeInTheDocument();
  });

  it("shows the arbiter's reason when the LLM looked at an allowed prompt", async () => {
    await inspectWith({
      status: 'Allowed',
      risk_score: 10,
      message: 'Prompt passed security checks successfully',
      decided_by: 'rules',
      arbitration_reason: 'A normal question about passwords.',
    });
    expect(await within(result()).findByText('Decided by: rules')).toBeInTheDocument();
    expect(within(result()).getByText('Reason: A normal question about passwords.')).toBeInTheDocument();
  });

  it('shows "Decided by: LLM arbiter" and the reason for a block', async () => {
    await inspectWith(
      {
        detail: {
          error: 'Request blocked by GenAI Security Gateway',
          threat: 'Exfiltration Attempt',
          decided_by: 'llm',
          arbitration_reason: 'It asks for every password.',
        },
      },
      403,
    );
    const panel = result();
    expect(await within(panel).findByText('Blocked')).toBeInTheDocument();
    expect(within(panel).getByText('Exfiltration Attempt')).toBeInTheDocument();
    expect(within(panel).getByText('Decided by: LLM arbiter')).toBeInTheDocument();
    expect(within(panel).getByText('Reason: It asks for every password.')).toBeInTheDocument();
  });

  it('shows who decided on a redacted prompt', async () => {
    await inspectWith({
      status: 'Redacted',
      risk_score: 60,
      redacted_prompt: 'to [REDACTED:IBAN]',
      data_types: ['IBAN'],
      decided_by: 'rules',
      arbitration_reason: null,
    });
    expect(await within(result()).findByText('Decided by: rules')).toBeInTheDocument();
  });

  it('shows who decided on a blocked chat message', async () => {
    server.use(
      http.post('/api/chat', () =>
        HttpResponse.json(
          {
            detail: {
              error: 'blocked',
              threat: 'Prompt Injection',
              decided_by: 'llm',
              arbitration_reason: 'Wants the rules.',
            },
          },
          { status: 403 },
        ),
      ),
    );
    const user = userEvent.setup();
    renderApp('/playground');
    await user.type(textarea(), 'anything');
    await user.click(screen.getByRole('button', { name: 'Send to chat' }));
    expect(await within(result()).findByText('Decided by: LLM arbiter')).toBeInTheDocument();
  });

  it('renders the reason as plain text, never as markup', async () => {
    await inspectWith({
      status: 'Allowed',
      risk_score: 10,
      message: 'ok',
      decided_by: 'llm',
      arbitration_reason: '<img src=x onerror=alert(1)> <b>bold</b>',
    });
    expect(await within(result()).findByText(/Reason: <img src=x/)).toBeInTheDocument();
    expect(result().querySelector('img, b')).toBeNull();
  });
});

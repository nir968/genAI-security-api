import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';

import { sampleHistory } from '../test/fixtures';
import { server } from '../test/server';
import { getHistory, inspectPrompt } from './client';

describe('arbitration fields', () => {
  it('keeps decided_by and the reason on a blocked inspect result', async () => {
    server.use(
      http.post('/api/inspect', () =>
        HttpResponse.json(
          {
            detail: {
              error: 'blocked',
              threat: 'Exfiltration Attempt',
              decided_by: 'llm',
              arbitration_reason: 'Asks for passwords.',
            },
          },
          { status: 403 },
        ),
      ),
    );
    const result = await inspectPrompt('x');
    expect(result.kind).toBe('blocked');
    if (result.kind === 'blocked') {
      expect(result.detail).toMatchObject({
        threat: 'Exfiltration Attempt',
        decided_by: 'llm',
        arbitration_reason: 'Asks for passwords.',
      });
    }
  });

  it('passes decided_by through on a 200 and on the history records', async () => {
    server.use(
      http.post('/api/inspect', () =>
        HttpResponse.json({
          status: 'Allowed',
          risk_score: 10,
          message: 'ok',
          decided_by: 'rules',
          arbitration_reason: null,
        }),
      ),
      http.get('/api/history', () =>
        HttpResponse.json({ records: [{ ...sampleHistory()[0], decided_by: 'llm', arbitration_reason: 'r' }] }),
      ),
    );
    const inspected = await inspectPrompt('x');
    expect(inspected.kind === 'ok' && inspected.data.decided_by).toBe('rules');
    expect((await getHistory(24)).records[0]).toMatchObject({ decided_by: 'llm', arbitration_reason: 'r' });
  });
});

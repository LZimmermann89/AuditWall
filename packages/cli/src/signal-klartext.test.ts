import { describe, expect, it } from 'vitest';

import { signalKlartext } from '@auditwall/export-pack';
import { STANDARD_RULES } from '@auditwall/policy-engine';

/** Der Bericht richtet sich an Menschen ohne Vorwissen; kein Kürzel darf übrig bleiben. */
describe('Klartext im Bericht', () => {
  it.each(STANDARD_RULES.map((regel) => [regel.id, regel.risk_signal]))(
    '%s hat einen eigenen Satz',
    (_id, signal) => {
      const satz = signalKlartext(signal);
      expect(satz).not.toContain(signal);
      expect(satz).not.toBe(signalKlartext('gibt-es-nicht'));
      expect(satz.length).toBeGreaterThan(30);
    },
  );
});

/**
 * Tests für das eigene, schlanke Argument-Parsing.
 */

import { describe, expect, it } from 'vitest';

import { parseArgs } from './args.js';
import { CliError } from './context.js';

describe('parseArgs', () => {
  it('parst Wert-Optionen in beiden Schreibweisen', () => {
    const a = parseArgs(['--workspace', 'firma-x'], { options: ['workspace'] });
    expect(a.options['workspace']).toBe('firma-x');
    const b = parseArgs(['--workspace=firma-y'], { options: ['workspace'] });
    expect(b.options['workspace']).toBe('firma-y');
  });

  it('parst Schalter und Positionsargumente', () => {
    const args = parseArgs(['abc', '--json'], { flags: ['json'], maxPositionals: 1 });
    expect(args.positionals).toEqual(['abc']);
    expect(args.flags.has('json')).toBe(true);
  });

  it('wirft bei unbekannter Option', () => {
    expect(() => parseArgs(['--nope'], {})).toThrowError(CliError);
    expect(() => parseArgs(['--nope'], {})).toThrowError(/Unbekannte Option/);
  });

  it('wirft bei fehlendem Optionswert', () => {
    expect(() => parseArgs(['--workspace'], { options: ['workspace'] })).toThrowError(
      /benötigt einen Wert/,
    );
    expect(() =>
      parseArgs(['--workspace', '--json'], { options: ['workspace'], flags: ['json'] }),
    ).toThrowError(/benötigt einen Wert/);
    expect(() => parseArgs(['--workspace='], { options: ['workspace'] })).toThrowError(
      /nicht-leeren Wert/,
    );
  });

  it('wirft bei Wert für einen Schalter', () => {
    expect(() => parseArgs(['--json=1'], { flags: ['json'] })).toThrowError(/erwartet keinen Wert/);
  });

  it('wirft bei zu vielen Positionsargumenten', () => {
    expect(() => parseArgs(['a', 'b'], { maxPositionals: 1 })).toThrowError(
      /Unerwartetes Argument/,
    );
  });
});

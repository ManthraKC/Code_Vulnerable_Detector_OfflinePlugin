import * as child_process from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { Finding } from './vulnerabilityDetector';

const LLM_BINARY_PATH = process.env.LLM_BINARY_PATH || '';

export class LLMSuggester {
  constructor() {}

  /**
   * Check if LLM binary is available
   */
  available(): boolean {
    try {
      return !!LLM_BINARY_PATH && fs.existsSync(LLM_BINARY_PATH);
    } catch {
      return false;
    }
  }

  /**
   * Enrich findings with suggestions from LLM
   */
  async enrichFindings(findings: Finding[]): Promise<Finding[]> {
    if (!this.available()) return findings;

    // Create prompt for LLM
    const prompt = findings
      .map(
        f =>
          `Line ${f.line}: ${f.snippet}\nType: ${f.vulnClass}\nExplain and suggest a short fix:`
      )
      .join('\n\n');

    return new Promise((resolve, reject) => {
      const cp = child_process.spawn(LLM_BINARY_PATH, [], {
        stdio: ['pipe', 'pipe', 'pipe'],
      });

      let out = '';

      cp.stdout.on('data', data => (out += data.toString()));
      cp.stderr.on('data', data => console.error('LLM ERR', data.toString()));

      cp.on('close', code => {
        const lines = out.trim().split(/\n+/);
        const enriched = findings.map((f, i) => {
          // safely handle cases where LLM output has fewer lines
          const extra = lines[i] ?? '';
          return {
            ...f,
            explanation: (f.explanation || '') + (extra ? '\nLLM: ' + extra : ''),
          };
        });
        resolve(enriched);
      });

      cp.stdin.write(prompt);
      cp.stdin.end();
    });
  }
}

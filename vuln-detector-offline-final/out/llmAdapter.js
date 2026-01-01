"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || function (mod) {
    if (mod && mod.__esModule) return mod;
    var result = {};
    if (mod != null) for (var k in mod) if (k !== "default" && Object.prototype.hasOwnProperty.call(mod, k)) __createBinding(result, mod, k);
    __setModuleDefault(result, mod);
    return result;
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.LLMSuggester = void 0;
const child_process = __importStar(require("child_process"));
const fs = __importStar(require("fs"));
const LLM_BINARY_PATH = process.env.LLM_BINARY_PATH || '';
class LLMSuggester {
    constructor() { }
    /**
     * Check if LLM binary is available
     */
    available() {
        try {
            return !!LLM_BINARY_PATH && fs.existsSync(LLM_BINARY_PATH);
        }
        catch {
            return false;
        }
    }
    /**
     * Enrich findings with suggestions from LLM
     */
    async enrichFindings(findings) {
        if (!this.available())
            return findings;
        // Create prompt for LLM
        const prompt = findings
            .map(f => `Line ${f.line}: ${f.snippet}\nType: ${f.vulnClass}\nExplain and suggest a short fix:`)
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
exports.LLMSuggester = LLMSuggester;
//# sourceMappingURL=llmAdapter.js.map
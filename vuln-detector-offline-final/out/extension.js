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
exports.deactivate = exports.activate = void 0;
const vscode = __importStar(require("vscode"));
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
function activate(context) {
    const output = vscode.window.createOutputChannel("Vuln Detector");
    output.appendLine("Vuln Detector activated");
    // Load rules.json safely
    const rulesPath = path.join(context.extensionPath, "rules.json");
    let rulesData;
    try {
        rulesData = fs.readFileSync(rulesPath, "utf8");
        output.appendLine(`Loaded ${rulesPath}`);
    }
    catch (err) {
        vscode.window.showErrorMessage("Failed to load rules.json");
        console.error(err);
    }
    // Register command
    const disposable = vscode.commands.registerCommand("vuln-detector.start", () => {
        vscode.window.showInformationMessage("Vuln Detector started!");
        output.show(true);
    });
    context.subscriptions.push(disposable);
}
exports.activate = activate;
function deactivate() {
    console.log("Vuln Detector deactivated");
}
exports.deactivate = deactivate;
//# sourceMappingURL=extension.js.map
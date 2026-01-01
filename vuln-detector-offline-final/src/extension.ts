import * as vscode from "vscode";
import * as fs from "fs";
import * as path from "path";

export function activate(context: vscode.ExtensionContext) {
  const output = vscode.window.createOutputChannel("Vuln Detector");
  output.appendLine("Vuln Detector activated");

  // Load rules.json safely
  const rulesPath = path.join(context.extensionPath, "rules.json");
  let rulesData: string;
  try {
    rulesData = fs.readFileSync(rulesPath, "utf8");
    output.appendLine(`Loaded ${rulesPath}`);
  } catch (err) {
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

export function deactivate() {
  console.log("Vuln Detector deactivated");
}

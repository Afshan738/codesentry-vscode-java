// src/extension.ts
import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import { spawn, ChildProcess } from 'child_process';



interface Finding {
    type: string;
    status: string;
    severity: string;
    confidence: number;
    detector: string;
    description: string;
    recommendation: string;
    line_number: number;
    code_snippet: string;
    match_context: string;
    cwe_link: string;
    owasp_link: string;
}

interface Config {
    scanOnSave: boolean;
    severityThreshold: string;
    maxFileSize: number;
}

class LicenseManager {
    private static TRIAL_DAYS = 60;
    
    static getLicenseStatus(context: vscode.ExtensionContext): {
        isTrial: boolean;
        isPro: boolean;
        daysRemaining: number;
        isExpired: boolean;
    } {
        const proLicense = context.globalState.get('proLicense');
        if (proLicense) {
            return {
                isTrial: false,
                isPro: true,
                daysRemaining: -1,
                isExpired: false
            };
        }
        
        let installDate = context.globalState.get<number>('installDate');
        if (!installDate) {
            installDate = Date.now();
            context.globalState.update('installDate', installDate);
        }
        
        const now = Date.now();
        const daysUsed = Math.floor((now - installDate) / (1000 * 60 * 60 * 24));
        const daysRemaining = Math.max(0, this.TRIAL_DAYS - daysUsed);
        
        return {
            isTrial: true,
            isPro: false,
            daysRemaining: daysRemaining,
            isExpired: daysRemaining === 0
        };
    }
    
    static async activateProLicense(context: vscode.ExtensionContext): Promise<boolean> {
        const licenseKey = await vscode.window.showInputBox({
            prompt: 'Enter your CodeSentry PRO license key',
            placeHolder: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX',
            password: true
        });
        
        if (!licenseKey) {
            return false;
        }
        
        if (licenseKey.length === 32 && /^[A-Z0-9]+$/.test(licenseKey)) {
            context.globalState.update('proLicense', licenseKey);
            vscode.window.showInformationMessage('CodeSentry PRO activated successfully');
            return true;
        } else {
            vscode.window.showErrorMessage('Invalid license key. Please check and try again.');
            return false;
        }
    }
}

class PythonEngine {
    private pythonProcess: ChildProcess | null = null;
    private isInitialized: boolean = false;
    private pendingRequests: Map<string, (result: any) => void> = new Map();
    private requestId: number = 0;
    private context: vscode.ExtensionContext;

    constructor(context: vscode.ExtensionContext) {
        this.context = context;
    }

    async checkPython(): Promise<boolean> {
        try {
            const result = await this.execCommand('python3', ['--version']);
            const match = result.match(/Python (\d+)\.(\d+)\.(\d+)/);
            if (match) {
                const major = parseInt(match[1]);
                const minor = parseInt(match[2]);
                return major >= 3 && minor >= 8;
            }
            return false;
        } catch {
            try {
                const result = await this.execCommand('python', ['--version']);
                const match = result.match(/Python (\d+)\.(\d+)\.(\d+)/);
                if (match) {
                    const major = parseInt(match[1]);
                    const minor = parseInt(match[2]);
                    return major >= 3 && minor >= 8;
                }
                return false;
            } catch {
                return false;
            }
        }
    }

    async scanCode(code: string, filename: string): Promise<Finding[]> {
        if (!this.isInitialized) {
            await this.initialize();
        }

        return new Promise((resolve, reject) => {
            const id = this.requestId++;
            this.pendingRequests.set(id.toString(), resolve);

            if (this.pythonProcess && this.pythonProcess.stdin) {
                const request = JSON.stringify({
                    id: id,
                    code: code,
                    filename: filename
                });
                this.pythonProcess.stdin.write(request + '\n');
            } else {
                reject(new Error('Python process not available'));
            }
        });
    }

    private async initialize(): Promise<void> {
        if (this.isInitialized) {
            return;
        }

        try {
            const pythonPath = await this.findPython();
            const serverPath = path.join(this.context.extensionPath, 'python', 'server.py');

            console.log(`[CodeSentry] Python path: ${pythonPath}`);
            console.log(`[CodeSentry] Server path: ${serverPath}`);

            if (!fs.existsSync(serverPath)) {
                const errorMsg = `Python server not found at: ${serverPath}`;
                console.error(`[CodeSentry] ${errorMsg}`);
                vscode.window.showErrorMessage(errorMsg);
                throw new Error(errorMsg);
            }

            // Spawn Python process with more explicit options
            this.pythonProcess = spawn(pythonPath, [serverPath], {
                stdio: ['pipe', 'pipe', 'pipe'],
                env: process.env,
                windowsHide: false
            });

            console.log(`[CodeSentry] Spawned Python process with PID: ${this.pythonProcess.pid}`);

            // Handle process errors
            this.pythonProcess.on('error', (err) => {
                console.error(`[CodeSentry] Python process error: ${err.message}`);
                vscode.window.showErrorMessage(`Python process error: ${err.message}`);
            });

            // Handle stdout
            this.pythonProcess.stdout?.on('data', (data) => {
                const output = data.toString();
                console.log(`[CodeSentry] Python stdout: ${output.trim()}`);
                try {
                    const lines = output.split('\n').filter((l: string) => l.trim());
                    for (const line of lines) {
                        const response = JSON.parse(line);
                        const id = response.id.toString();
                        const resolve = this.pendingRequests.get(id);
                        if (resolve) {
                            resolve(response.result);
                            this.pendingRequests.delete(id);
                        }
                    }
                } catch (error) {
                    console.error('[CodeSentry] Error parsing Python response:', error);
                }
            });

            // Handle stderr
            this.pythonProcess.stderr?.on('data', (data) => {
                const errorOutput = data.toString();
                console.error(`[CodeSentry] Python stderr: ${errorOutput}`);
                // Show errors to user if they are important
                if (errorOutput.includes('Error') || errorOutput.includes('Traceback')) {
                    vscode.window.showErrorMessage(`Python error: ${errorOutput.substring(0, 200)}`);
                }
            });

            // Handle process exit
            this.pythonProcess.on('exit', (code) => {
                console.log(`[CodeSentry] Python process exited with code ${code}`);
                this.isInitialized = false;
                this.pythonProcess = null;
                if (code !== 0) {
                    vscode.window.showErrorMessage(`Python process exited with code ${code}`);
                }
            });

            // Wait for initialization
            await new Promise((resolve) => setTimeout(resolve, 1500));
            
            // Check if process is still running
            if (!this.pythonProcess || this.pythonProcess.killed) {
                throw new Error('Python process died during initialization');
            }
            
            this.isInitialized = true;
            console.log('[CodeSentry] Python engine initialized successfully');
            
        } catch (error: any) {
            console.error(`[CodeSentry] Initialization failed: ${error.message}`);
            vscode.window.showErrorMessage(`Python initialization failed: ${error.message}`);
            throw error;
        }
    }

    private async findPython(): Promise<string> {
        // Comprehensive list of possible Python locations
        const pythonPaths = [
            // Your exact Python path
            "C:\\Users\\PMLS\\AppData\\Local\\Programs\\Python\\Python313\\python.exe",
            "C:\\Users\\PMLS\\AppData\\Local\\Microsoft\\WindowsApps\\python.exe",
            // Common installation paths
            "C:\\Program Files\\Python313\\python.exe",
            "C:\\Python313\\python.exe",
            "C:\\Program Files\\Python312\\python.exe",
            "C:\\Python312\\python.exe",
            "C:\\Program Files\\Python311\\python.exe",
            "C:\\Python311\\python.exe",
            // Standard PATH commands
            "python",
            "python3"
        ];
        
        let foundPath: string | null = null;
        
        for (const path of pythonPaths) {
            try {
                console.log(`[CodeSentry] Trying Python at: ${path}`);
                const result = await this.execCommand(path, ['--version']);
                const match = result.match(/Python (\d+)\.(\d+)\.(\d+)/);
                if (match) {
                    const major = parseInt(match[1]);
                    const minor = parseInt(match[2]);
                    if (major >= 3 && minor >= 8) {
                        console.log(`[CodeSentry] Found Python ${major}.${minor} at: ${path}`);
                        foundPath = path;
                        break;
                    } else {
                        console.log(`[CodeSentry] Python at ${path} is version ${major}.${minor} (need 3.8+)`);
                    }
                }
            } catch (error) {
                console.log(`[CodeSentry] Python not found at: ${path}`);
                continue;
            }
        }
        
        if (!foundPath) {
            const errorMsg = 'Python 3.8+ not found. Please install Python and add it to your PATH.';
            console.error(`[CodeSentry] ${errorMsg}`);
            vscode.window.showErrorMessage(errorMsg);
            throw new Error(errorMsg);
        }
        
        return foundPath;
    }

    private execCommand(command: string, args: string[]): Promise<string> {
        return new Promise((resolve, reject) => {
            const process = spawn(command, args);
            let output = '';
            let error = '';

            process.stdout?.on('data', (data) => {
                output += data.toString();
            });

            process.stderr?.on('data', (data) => {
                error += data.toString();
            });

            process.on('close', (code) => {
                if (code === 0) {
                    resolve(output);
                } else {
                    reject(new Error(error || `Command failed with code ${code}`));
                }
            });

            // Add a timeout to prevent hanging
            setTimeout(() => {
                process.kill();
                reject(new Error('Command timed out'));
            }, 5000);
        });
    }

    dispose() {
        if (this.pythonProcess) {
            this.pythonProcess.kill();
            this.pythonProcess = null;
        }
        this.isInitialized = false;
        this.pendingRequests.clear();
    }
}


async function findJavaFiles(dir: string): Promise<string[]> {
    const files: string[] = [];
    
    function walk(directory: string) {
        try {
            const entries = fs.readdirSync(directory);
            for (const entry of entries) {
                const fullPath = path.join(directory, entry);
                const stat = fs.statSync(fullPath);
                if (stat.isDirectory()) {
                    const skipDirs = ['node_modules', '.git', 'build', 'dist', 'target', 'out', 'bin', '.vscode'];
                    if (!skipDirs.includes(entry)) {
                        walk(fullPath);
                    }
                } else if (entry.endsWith('.java')) {
                    files.push(fullPath);
                }
            }
        } catch (error) {
            // Ignore permission errors
        }
    }
    
    walk(dir);
    return files;
}

function getSeverity(severity: string): vscode.DiagnosticSeverity {
    switch (severity) {
        case 'Critical': return vscode.DiagnosticSeverity.Error;
        case 'High': return vscode.DiagnosticSeverity.Error;
        case 'Medium': return vscode.DiagnosticSeverity.Warning;
        case 'Low': return vscode.DiagnosticSeverity.Information;
        default: return vscode.DiagnosticSeverity.Information;
    }
}

function getConfig(): Config {
    const config = vscode.workspace.getConfiguration('codesentry');
    return {
        scanOnSave: config.get('scanOnSave', false),
        severityThreshold: config.get('severityThreshold', 'High'),
        maxFileSize: config.get('maxFileSize', 1024)
    };
}



async function scanCode(document: vscode.TextDocument, engine: PythonEngine, config: Config) {
    try {
        const code = document.getText();
        
        const fileSizeKB = code.length / 1024;
        if (fileSizeKB > config.maxFileSize) {
            vscode.window.showWarningMessage(
                `File too large (${fileSizeKB.toFixed(0)}KB > ${config.maxFileSize}KB). Skipping scan.`
            );
            return;
        }
        
        const findings = await engine.scanCode(code, document.fileName);
        displayFindings(findings, document);
        showSummary(findings);
        
    } catch (error: any) {
        vscode.window.showErrorMessage(`Scan failed: ${error.message}`);
    }
}

async function scanProject(projectPath: string, engine: PythonEngine, config: Config) {
    try {
        const javaFiles = await findJavaFiles(projectPath);
        if (javaFiles.length === 0) {
            vscode.window.showInformationMessage('No Java files found in project.');
            return;
        }

        vscode.window.showInformationMessage(`Found ${javaFiles.length} Java files. Scanning...`);

        let totalFindings = 0;
        let filesWithIssues = 0;

        for (const file of javaFiles) {
            try {
                const content = fs.readFileSync(file, 'utf-8');
                const findings = await engine.scanCode(content, file);
                if (findings.length > 0) {
                    totalFindings += findings.length;
                    filesWithIssues++;
                }
            } catch (error) {
                console.error(`Error scanning ${file}:`, error);
            }
        }

        vscode.window.showInformationMessage(
            `Project scan complete. ${totalFindings} vulnerabilities found in ${filesWithIssues} files.`
        );
        
    } catch (error: any) {
        vscode.window.showErrorMessage(`Project scan failed: ${error.message}`);
    }
}

function displayFindings(findings: Finding[], document: vscode.TextDocument) {
    const diagnostics: vscode.Diagnostic[] = [];

    for (const finding of findings) {
        const severity = getSeverity(finding.severity);
        const line = Math.max(0, finding.line_number - 1);
        const lineText = document.lineAt(Math.min(line, document.lineCount - 1)).text;
        const range = new vscode.Range(line, 0, line, lineText.length);

        const message = `[${finding.severity}] ${finding.type}\n${finding.description}\n\nFix: ${finding.recommendation}`;
        const diagnostic = new vscode.Diagnostic(range, message, severity);
        
        diagnostic.source = 'CodeSentry';
        if (finding.cwe_link) {
            diagnostic.code = {
                value: 'CWE',
                target: vscode.Uri.parse(finding.cwe_link)
            };
        }
        
        diagnostics.push(diagnostic);
    }

    const collection = vscode.languages.createDiagnosticCollection('codesentry');
    collection.set(document.uri, diagnostics);
}

function showSummary(findings: Finding[]) {
    const critical = findings.filter(f => f.severity === 'Critical').length;
    const high = findings.filter(f => f.severity === 'High').length;
    const medium = findings.filter(f => f.severity === 'Medium').length;
    const low = findings.filter(f => f.severity === 'Low').length;

    let message = 'Scan complete.';
    if (critical > 0) message += ` ${critical} Critical`;
    if (high > 0) message += ` ${high} High`;
    if (medium > 0) message += ` ${medium} Medium`;
    if (low > 0) message += ` ${low} Low`;
    if (findings.length === 0) message += ' No vulnerabilities found.';

    vscode.window.showInformationMessage(message);
}



export function activate(context: vscode.ExtensionContext) {
    console.log('CodeSentry Java Scanner is now active.');

    const pythonEngine = new PythonEngine(context);
    const config = getConfig();

    
    
    const license = LicenseManager.getLicenseStatus(context);
    
    if (license.isPro) {
        console.log('PRO license activated');
        vscode.window.showInformationMessage('CodeSentry PRO activated.');
    } else if (license.isTrial && !license.isExpired) {
        console.log(`Free trial: ${license.daysRemaining} days remaining`);
        vscode.window.showInformationMessage(
            `CodeSentry Free Trial: ${license.daysRemaining} days remaining`
        );
    } else if (license.isExpired) {
        console.log('Free trial expired');
        vscode.window.showWarningMessage(
            'CodeSentry Free Trial has expired. Activate PRO to continue using full features.',
            'Activate PRO'
        ).then(selection => {
            if (selection === 'Activate PRO') {
                LicenseManager.activateProLicense(context);
            }
        });
    }


    
    const statusBarItem = vscode.window.createStatusBarItem(
        vscode.StatusBarAlignment.Right,
        100
    );
    
    if (license.isPro) {
        statusBarItem.text = "$(shield) CodeSentry PRO";
        statusBarItem.tooltip = "CodeSentry PRO - Click to scan";
    } else if (license.isTrial && !license.isExpired) {
        statusBarItem.text = `$(shield) CodeSentry (${license.daysRemaining}d)`;
        statusBarItem.tooltip = `CodeSentry Free Trial: ${license.daysRemaining} days remaining`;
    } else {
        statusBarItem.text = "$(shield) CodeSentry (EXPIRED)";
        statusBarItem.tooltip = "CodeSentry trial expired - Click to activate PRO";
    }
    
    statusBarItem.command = 'codesentry.scanJava';
    statusBarItem.show();

  
    
    const scanCommand = vscode.commands.registerCommand('codesentry.scanJava', async () => {
        const editor = vscode.window.activeTextEditor;
        if (!editor) {
            vscode.window.showErrorMessage('No Java file open.');
            return;
        }
        if (editor.document.languageId !== 'java') {
            vscode.window.showErrorMessage('Not a Java file.');
            return;
        }
        await scanCode(editor.document, pythonEngine, config);
    });

    // Register the scanFileCommand (this was missing!)
    const scanFileCommand = vscode.commands.registerCommand('codesentry.scanJavaFile', async () => {
        const editor = vscode.window.activeTextEditor;
        if (!editor) {
            vscode.window.showErrorMessage('No Java file open.');
            return;
        }
        if (editor.document.languageId !== 'java') {
            vscode.window.showErrorMessage('Not a Java file.');
            return;
        }
        await scanCode(editor.document, pythonEngine, config);
    });

    const scanProjectCommand = vscode.commands.registerCommand('codesentry.scanJavaProject', async () => {
        const workspaceFolder = vscode.workspace.workspaceFolders?.[0];
        if (!workspaceFolder) {
            vscode.window.showErrorMessage('No workspace folder open.');
            return;
        }
        await scanProject(workspaceFolder.uri.fsPath, pythonEngine, config);
    });

    const activateProCommand = vscode.commands.registerCommand('codesentry.activatePro', async () => {
        await LicenseManager.activateProLicense(context);
        const newLicense = LicenseManager.getLicenseStatus(context);
        if (newLicense.isPro) {
            statusBarItem.text = "$(shield) CodeSentry PRO";
            statusBarItem.tooltip = "CodeSentry PRO - Click to scan";
        }
        statusBarItem.show();
    });

   
    
    const onSave = vscode.workspace.onDidSaveTextDocument(async (document) => {
        if (document.languageId === 'java' && config.scanOnSave) {
            const licenseStatus = LicenseManager.getLicenseStatus(context);
            if (!licenseStatus.isExpired || licenseStatus.isPro) {
                await scanCode(document, pythonEngine, config);
            }
        }
    });

   
    
    pythonEngine.checkPython().then((available) => {
        if (!available) {
            vscode.window.showErrorMessage(
                'Python 3.8+ is required for CodeSentry. Please install Python and add it to your PATH.',
                'Learn More'
            ).then((selection) => {
                if (selection === 'Learn More') {
                    vscode.env.openExternal(
                        vscode.Uri.parse('https://www.python.org/downloads/')
                    );
                }
            });
        }
    });

   
    
    context.subscriptions.push(
        scanCommand,
        scanFileCommand,
        scanProjectCommand,
        activateProCommand,
        onSave,
        statusBarItem,
        pythonEngine
    );
}



export function deactivate() {
    console.log('CodeSentry Java Scanner deactivated.');
}
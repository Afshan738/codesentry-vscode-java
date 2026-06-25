# python/server.py
"""
CodeSentry Java Scanner - Python Server
Copyright (c) 2026 Afshan Qasim. All rights reserved.
This software is proprietary and confidential.
"""

import sys
import os
import json
import traceback
from typing import List, Dict, Any

# Add detectors to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Import your detectors
from detectors.java.java_static_analyzer import JavaStaticAnalyzer
from detectors.java.ssrf_redirect_detector import detect_ssrf_redirect_java


def scan_java_code(code: str) -> List[Dict[str, Any]]:
    """
    Run JavaStaticAnalyzer and SSRF/Redirect detector on the provided code.
    
    Args:
        code: Java source code as string
        
    Returns:
        List of vulnerability findings
    """
    findings = []
    
    try:
        # 1. Run main Java analyzer
        print("[INFO] Running Java Static Analyzer...", file=sys.stderr)
        analyzer = JavaStaticAnalyzer()
        main_findings = analyzer.analyze(code)
        
        if main_findings:
            print(f"[INFO] Main analyzer found {len(main_findings)} findings", file=sys.stderr)
            findings.extend(main_findings)
        else:
            print("[INFO] Main analyzer found no findings", file=sys.stderr)
        
        # 2. Run SSRF + Redirect detector
        print("[INFO] Running SSRF + Redirect detector...", file=sys.stderr)
        ssrf_findings = detect_ssrf_redirect_java(code)
        
        if ssrf_findings:
            print(f"[INFO] SSRF detector found {len(ssrf_findings)} findings", file=sys.stderr)
            findings.extend(ssrf_findings)
        else:
            print("[INFO] SSRF detector found no findings", file=sys.stderr)
        
        # 3. Deduplicate findings by (type, line_number)
        seen = set()
        unique_findings = []
        for f in findings:
            key = (f.get("type", ""), f.get("line_number", 0))
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)
        
        print(f"[INFO] Total unique findings: {len(unique_findings)}", file=sys.stderr)
        return unique_findings
        
    except Exception as e:
        print(f"[ERROR] Analysis failed: {str(e)}", file=sys.stderr)
        print(traceback.format_exc(), file=sys.stderr)
        return [{
            "type": "Analysis Error",
            "status": "ERROR",
            "severity": "Low",
            "confidence": 0.0,
            "detector": "Python Server",
            "description": f"Error analyzing code: {str(e)}",
            "recommendation": "Check the code for syntax errors or report this issue.",
            "line_number": 0,
            "code_snippet": "",
            "match_context": "Error",
            "cwe_link": "",
            "owasp_link": ""
        }]


def main():
    """
    Main server loop - reads JSON requests from stdin, writes responses to stdout.
    """
    print("[INFO] CodeSentry Java Scanner Server started", file=sys.stderr)
    print("[INFO] Waiting for requests...", file=sys.stderr)
    
    while True:
        try:
            # Read a line from stdin
            line = sys.stdin.readline()
            if not line:
                print("[INFO] stdin closed, exiting", file=sys.stderr)
                break
            
            # Parse request
            request = json.loads(line.strip())
            request_id = request.get('id', -1)
            code = request.get('code', '')
            filename = request.get('filename', 'unknown.java')
            
            print(f"[INFO] Processing request {request_id} for file: {filename}", file=sys.stderr)
            print(f"[INFO] Code length: {len(code)} characters", file=sys.stderr)
            
            # Run analysis
            result = scan_java_code(code)
            
            # Send response
            response = json.dumps({
                'id': request_id,
                'result': result
            })
            print(response, flush=True)
            print(f"[INFO] Request {request_id} completed", file=sys.stderr)
            
        except json.JSONDecodeError as e:
            print(f"[ERROR] Invalid JSON: {e}", file=sys.stderr)
            error_response = json.dumps({
                'id': -1,
                'error': f'Invalid JSON: {str(e)}',
                'result': []
            })
            print(error_response, flush=True)
            
        except Exception as e:
            print(f"[ERROR] Unexpected error: {str(e)}", file=sys.stderr)
            print(traceback.format_exc(), file=sys.stderr)
            error_response = json.dumps({
                'id': request.get('id', -1) if 'request' in locals() else -1,
                'error': str(e),
                'result': []
            })
            print(error_response, flush=True)


if __name__ == '__main__':
    main()
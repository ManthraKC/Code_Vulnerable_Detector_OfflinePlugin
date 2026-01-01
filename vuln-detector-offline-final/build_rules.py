import json,pickle
rules = [
  {
    "id": "BUF_OVF_001",
    "vulnClass": "Buffer Overflow",
    "message": "Use of gets() / unsafe input",
    "regex": "\\\\bgets\\\\s*\\\\(",
    "flags": "g",
    "explanation": "gets() has no bounds checking.",
    "fix": "Use fgets with size",
    "languages": [
      "c",
      "cpp"
    ]
  },
  {
    "id": "BUF_OVF_002",
    "vulnClass": "Buffer Overflow",
    "message": "strcpy/strcat/sprintf without bounds",
    "regex": "\\\\b(strcpy|strcat|sprintf)\\\\s*\\\\(",
    "flags": "g",
    "explanation": "These functions can overflow buffers.",
    "fix": "Use strncpy/strncat/snprintf",
    "languages": [
      "c",
      "cpp"
    ]
  },
  {
    "id": "SQL_INJ_001",
    "vulnClass": "SQL Injection",
    "message": "SQL via string concatenation",
    "regex": "(?:execute|executeQuery|executeUpdate|prepareStatement|createStatement)[\\\\s\\\\S]{0,120}(?:\\\\+|String\\\\.format)",
    "flags": "gi",
    "explanation": "Query built from concatenation.",
    "fix": "Use prepared statements",
    "languages": [
      "java",
      "text"
    ]
  },
  {
    "id": "SQL_INJ_002",
    "vulnClass": "SQL Injection",
    "message": "DB commands via shell/exec",
    "regex": "\\\\b(exec|system|popen|Runtime\\\\.getRuntime\\\\(\\\\)\\\\.exec)\\\\s*\\\\([^\\\\)]*(SELECT|INSERT|UPDATE|DELETE)",
    "flags": "gi",
    "explanation": "DB commands run via shell",
    "fix": "Use DB APIs / parameterized queries",
    "languages": [
      "java",
      "c",
      "cpp",
      "text"
    ]
  },
  {
    "id": "XSS_001",
    "vulnClass": "Cross-Site Scripting (XSS)",
    "message": "Direct HTML output of user data",
    "regex": "\\\\b(innerHTML|document\\\\.write|out\\\\.print|out\\\\.println|response\\\\.getWriter\\\\(\\\\)\\\\.write)\\\\b",
    "flags": "gi",
    "explanation": "User input written without escaping.",
    "fix": "Escape/encode output",
    "languages": [
      "java",
      "text"
    ]
  },
  {
    "id": "CMD_INJ_001",
    "vulnClass": "Command Injection",
    "message": "Runtime.exec/system with concat",
    "regex": "\\\\b(Runtime\\\\.getRuntime\\\\(\\\\)\\\\.exec|system|popen|CreateProcess(?:A|W))\\\\b[^\\\\n]*\\\\+",
    "flags": "gi",
    "explanation": "Commands built from untrusted input.",
    "fix": "Use arg arrays / validate input",
    "languages": [
      "java",
      "c",
      "cpp",
      "text"
    ]
  },
  {
    "id": "HARD_SECRET_001",
    "vulnClass": "Hardcoded Credentials",
    "message": "Hardcoded credential-like literal",
    "regex": "\\\\b(password|passwd|pwd|secret|api[_-]?key|token)\\\\b\\\\s*[:=]\\\\s*['\\\\\\\"](.{4,})['\\\\\\\"]",
    "flags": "gi",
    "explanation": "Credentials in source code.",
    "fix": "Use secret manager / env variables",
    "languages": [
      "c",
      "cpp",
      "java",
      "text"
    ]
  },
  {
    "id": "HARD_SECRET_002",
    "vulnClass": "Hardcoded Credentials",
    "message": "PEM/private key in file",
    "regex": "-----BEGIN (RSA|PRIVATE|ENCRYPTED) KEY-----",
    "flags": "g",
    "explanation": "Private key embedded in source.",
    "fix": "Remove keys and rotate",
    "languages": [
      "c",
      "cpp",
      "java",
      "text"
    ]
  },
  {
    "id": "PATH_TRAV_001",
    "vulnClass": "Path Traversal",
    "message": "Use of user input in file path",
    "regex": "\\\\b(open|fopen|FileInputStream|new File)\\\\([^\\\\)]*(request\\\\.getParameter|argv|env)",
    "flags": "gi",
    "explanation": "User input used to build file paths, risk of path traversal.",
    "fix": "Normalize and whitelist paths; validate input",
    "languages": [
      "c",
      "cpp",
      "java",
      "text"
    ]
  },
  {
    "id": "INSEC_DESER_001",
    "vulnClass": "Insecure Deserialization",
    "message": "Deserialization of untrusted data",
    "regex": "\\\\b(ObjectInputStream|readObject|deserialize)\\\\b",
    "flags": "gi",
    "explanation": "Deserializing untrusted data can lead to remote code execution.",
    "fix": "Avoid deserializing untrusted input; use safe formats and validation",
    "languages": [
      "java",
      "text"
    ]
  }
]
open('rules.json','w',encoding='utf8').write(json.dumps(rules,indent=2))
open('rules.pkl','wb').write(pickle.dumps(rules))
print('wrote rules.json and rules.pkl')

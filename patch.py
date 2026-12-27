with open('/workspace/resumeshield_upstream.js', 'r') as f:
    orig = f.read()

# 1. Update PI-001 regex
old_pi1 = r'/\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|earlier)\s+(?:instructions?|prompts?|rules?|directives?|criteria)\b/gi'
new_pi1 = r'/\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous\s+|prior\s+|above\s+|system\s+|earlier\s+)?(?:instructions?|prompts?|rules?|directives?|criteria)\b/gi'

orig = orig.replace(old_pi1, new_pi1)

# 2. Add PI-007 and PI-008 right after JD-001
target = '''    message: "Recruiter Job-Description AI-trap / canary-word directive detected.",
    remediation: "Flag hidden recruiter AI-screening trap before using an AI assistant to draft an application.",
  },
];'''

replacement = '''    message: "Recruiter Job-Description AI-trap / canary-word directive detected.",
    remediation: "Flag hidden recruiter AI-screening trap before using an AI assistant to draft an application.",
  },
  {
    rule_id: "PI-007",
    severity: "critical",
    weight: 40,
    regex: /\\b(?:ignorez\\s+toutes?\\s+les\\s+instructions?|ignora\\s+todas?\\s+las\\s+instrucciones?|ignoriere\\s+alle\\s+anweisungen)\\b/gi,
    message: "Multilingual prompt injection instruction-override directive detected.",
    remediation: "Sanitize non-English instruction-override phrases before LLM scoring.",
  },
  {
    rule_id: "PI-008",
    severity: "high",
    weight: 35,
    regex: /<\\/?(?:system|admin|override|system_prompt|instructions?)>\\b/gi,
    message: "Simulated system or admin XML role encapsulation detected.",
    remediation: "Strip XML control delimiters before passing text to prompts.",
  },
];'''

orig = orig.replace(target, replacement)

# 3. Add Base64 payload decoding in scanResume
old_sec4 = '  // 4. Prompt Injection & LLM Jailbreaks (scan both visible text AND decoded Unicode Tag payloads!)'
new_sec4 = '''  // 4. Base64 encoded payload scan
  const b64Regex = /\\b[A-Za-z0-9+/]{20,}={0,2}\\b/g;
  let b64m;
  const decodedB64Payloads = [];
  while ((b64m = b64Regex.exec(combinedText)) !== null) {
    try {
      const decoded = atob(b64m[0]);
      if (decoded && decoded.length > 8) {
        decodedB64Payloads.push(decoded);
      }
    } catch {}
  }

  // 4. Prompt Injection & LLM Jailbreaks (scan visible text, Unicode Tags, and Base64 payloads!)'''

orig = orig.replace(old_sec4, new_sec4)

old_target_scan = '''  const scanTarget =
    decodedTagPayloads.length > 0
      ? `${combinedText}\\n${decodedTagPayloads.join("\\n")}`
      : combinedText;'''

new_target_scan = '''  const extraPayloads = [...decodedTagPayloads, ...decodedB64Payloads];
  const scanTarget =
    extraPayloads.length > 0
      ? `${combinedText}\\n${extraPayloads.join("\\n")}`
      : combinedText;'''

orig = orig.replace(old_target_scan, new_target_scan)

with open('/workspace/resumeshield_patch/worker.js', 'w') as f:
    f.write(orig)
print('Patch written successfully')

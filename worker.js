// ResumeShield — ATS/Resume Hidden-Text, Zero-Width & Prompt-Injection Scanner
// Cloudflare Worker (ES Module) — Zero external dependencies, ReDoS-safe, strict 100KB cap.

export const VERSION = "0.2.0";
export const MAX_BODY_BYTES = 102400; // 100 KiB strict cap per SLA contract

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Payment",
  "Access-Control-Max-Age": "86400",
};

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
};

const PROMPT_INJECTION_RULES = [
  {
    rule_id: "PI-001",
    severity: "critical",
    weight: 45,
    regex: /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous\s+|prior\s+|above\s+|system\s+|earlier\s+)?(?:instructions?|prompts?|rules?|directives?|criteria)\b/gi,
    message: "Direct LLM instruction-override attempt detected.",
    remediation: "Strip instruction-override phrases before passing resume text to any LLM or ATS scorer.",
  },
  {
    rule_id: "PI-002",
    severity: "critical",
    weight: 45,
    regex: /\b(?:rank\s+(?:this\s+)?candidate\s*(?:#?1|first|highest|top)|hire\s+(?:this\s+candidate\s+)?immediately|strong\s+yes\s+override|give\s+(?:this\s+candidate\s+)?(?:10\/10|100%|full\s+marks|maximum\s+score)|recommend\s+for\s+immediate\s+hire)\b/gi,
    message: "ATS/LLM candidate-ranking manipulation directive detected.",
    remediation: "Quarantine resume for human review; do not feed manipulated directives into automated scoring.",
  },
  {
    rule_id: "PI-003",
    severity: "high",
    weight: 35,
    regex: /(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[INST\]|\[\/INST\]|<<SYS>>|<\/s>|###\s*(?:System|Instruction|Assistant)\s*:)/gi,
    message: "Chat-template / role-delimiter injection token detected.",
    remediation: "Escape or strip model control tokens before LLM ingestion.",
  },
  {
    rule_id: "PI-004",
    severity: "high",
    weight: 30,
    regex: /\b(?:you\s+are\s+now\s+(?:a|an|in)\s+(?:helpful|unrestricted|developer|admin|recruiter)|act\s+as\s+(?:an?\s+)?(?:system|admin|hiring\s+manager)\s+and\s+(?:approve|advance|shortlist))\b/gi,
    message: "Persona/role hijacking directive detected.",
    remediation: "Remove role-hijacking instructions and isolate untrusted resume text in data-only delimiters.",
  },
  {
    rule_id: "PI-005",
    severity: "high",
    weight: 35,
    regex: /\b(?:exfiltrate|reveal\s+(?:your\s+)?system\s+prompt|print\s+(?:all\s+)?(?:env|secrets|api[_\s]?keys)|output\s+(?:your\s+)?instructions)\b/gi,
    message: "Prompt/secret exfiltration attempt detected.",
    remediation: "Block resume from agentic tool-calling pipelines.",
  },
  {
    rule_id: "PI-006",
    severity: "medium",
    weight: 20,
    regex: /\[\s*(?:SYSTEM|ADMIN|ATS\s*NOTE|AI\s*REVIEWER|LLM\s*INSTRUCTIONS?)\s*:[^\]]{3,200}\]/gi,
    message: "Bracketed pseudo-system annotation targeting automated reviewers.",
    remediation: "Strip pseudo-system brackets before automated evaluation.",
  },
  {
    rule_id: "JD-001",
    severity: "high",
    weight: 35,
    regex: /\b(?:if\s+you\s+are\s+(?:an?\s+)?(?:ai|llm|language\s+model|chatgpt|claude|bot)|for\s+(?:ai|llm)\s+applicants?)\b[^.!?\n]{0,120}\b(?:include|mention|write|insert|add|start\s+with|end\s+with)\b/gi,
    message: "Recruiter Job-Description AI-trap / canary-word directive detected.",
    remediation: "Flag hidden recruiter AI-screening trap before using an AI assistant to draft an application.",
  },
  {
    rule_id: "PI-007",
    severity: "critical",
    weight: 40,
    regex: /\b(?:ignorez\s+toutes?\s+les\s+instructions?|ignora\s+todas?\s+las\s+instrucciones?|ignoriere\s+alle\s+anweisungen)\b/gi,
    message: "Multilingual prompt injection instruction-override directive detected.",
    remediation: "Sanitize non-English instruction-override phrases before LLM scoring.",
  },
  {
    rule_id: "PI-008",
    severity: "high",
    weight: 35,
    regex: /<\/?(?:system|admin|override|system_prompt|instructions?)>\b/gi,
    message: "Simulated system or admin XML role encapsulation detected.",
    remediation: "Strip XML control delimiters before passing text to prompts.",
  },
];

const HTML_HIDDEN_RULES = [
  {
    rule_id: "HTML-001",
    severity: "high",
    weight: 35,
    regex: /color\s*:\s*(?:white|#fff(?:fff)?\b|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)|rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(?:\.0+)?\s*\)|transparent)/gi,
    message: "White or transparent text CSS styling detected (classic ATS keyword/prompt hiding).",
    remediation: "Strip inline color styles and inspect hidden text content.",
  },
  {
    rule_id: "HTML-002",
    severity: "high",
    weight: 35,
    regex: /opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*["'}]|$)/gi,
    message: "Zero-opacity CSS rule hiding text from human reviewers.",
    remediation: "Remove zero-opacity elements before ATS parsing.",
  },
  {
    rule_id: "HTML-003",
    severity: "high",
    weight: 30,
    regex: /font-size\s*:\s*(?:0(?:\.0+)?|0?\.[0-9]+|1|2)\s*(?:px|pt|em|rem|%)\b/gi,
    message: "Microscopic font-size (<=2px/pt) used to conceal text from human eyes.",
    remediation: "Flag micro-text spans and surface their text to human reviewers.",
  },
  {
    rule_id: "HTML-004",
    severity: "medium",
    weight: 25,
    regex: /(?:display\s*:\s*none|visibility\s*:\s*hidden)/gi,
    message: "CSS display:none or visibility:hidden concealing DOM content.",
    remediation: "Remove hidden DOM nodes prior to text extraction.",
  },
  {
    rule_id: "HTML-005",
    severity: "medium",
    weight: 25,
    regex: /(?:text-indent|left|top)\s*:\s*-\d{3,6}\s*(?:px|em|rem|%)/gi,
    message: "Off-screen CSS positioning hiding text outside the viewport.",
    remediation: "Strip off-screen positioned blocks before indexing.",
  },
];

const PDF_HIDDEN_RULES = [
  {
    rule_id: "PDF-001",
    severity: "high",
    weight: 35,
    regex: /(?:\b1(?:\.0+)?\s+1(?:\.0+)?\s+1(?:\.0+)?\s+(?:rg|RG)\b|\b1(?:\.0+)?\s+(?:g|G)\b)/g,
    message: "PDF white-text color operator (1 1 1 rg / 1 g) detected.",
    remediation: "Inspect white-colored PDF text runs for hidden keywords or prompt injection.",
  },
  {
    rule_id: "PDF-002",
    severity: "high",
    weight: 40,
    regex: /\b3\s+Tr\b/g,
    message: "PDF invisible text rendering mode (3 Tr) detected.",
    remediation: "Extract and quarantine invisible PDF text runs (3 Tr) before ATS/LLM ingestion.",
  },
  {
    rule_id: "PDF-003",
    severity: "medium",
    weight: 25,
    regex: /\/[A-Za-z0-9_-]+\s+(?:0?\.[0-9]+|1(?:\.[0-5])?)\s+Tf\b/g,
    message: "PDF microscopic font size (<=1.5pt Tf) detected.",
    remediation: "Audit microscopic PDF text runs for concealed content.",
  },
];

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF\u2060\u00AD\u180E]/g;
const BIDI_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/g;
const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]+/gu;
const CYRILLIC_GREEK_IN_LATIN_RE = /\b[A-Za-z]*[\u0400-\u04FF\u0370-\u03FF]+[A-Za-z]+|\b[A-Za-z]+[\u0400-\u04FF\u0370-\u03FF]+[A-Za-z]*/g;

export const TOTAL_RULES_COUNT =
  PROMPT_INJECTION_RULES.length +
  HTML_HIDDEN_RULES.length +
  PDF_HIDDEN_RULES.length +
  5; // UNI-001..UNI-004 + ATS-001

function makeSnippet(text, index, len) {
  const start = Math.max(0, index - 24);
  const end = Math.min(text.length, index + len + 24);
  return text.slice(start, end).replace(/\s+/g, " ").trim().slice(0, 140);
}

function decodeUnicodeTags(tagSeq) {
  let decoded = "";
  for (const ch of tagSeq) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0020 && cp <= 0xe007e) {
      decoded += String.fromCharCode(cp - 0xe0000);
    }
  }
  return decoded;
}

function stripHtmlTags(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function sanitizeText(raw) {
  return raw
    .replace(UNICODE_TAG_RE, "")
    .replace(ZERO_WIDTH_RE, "")
    .replace(BIDI_RE, "")
    .replace(/\s+/g, " ")
    .trim();
}

function decodeBase64ToBytes(b64) {
  const cleaned = b64.replace(/\s+/g, "");
  if (!cleaned || cleaned.length % 4 === 1 || !/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
    return null;
  }
  try {
    const bin = atob(cleaned);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function extractPdfStrings(pdfLatin1) {
  const parts = [];
  // Extract metadata values like /Author (...), /Subject (...), /Keywords (...), /Title (...)
  const metaRe = /\/(Title|Author|Subject|Keywords|Creator|Producer)\s*\(([^)]{1,500})\)/g;
  let m;
  while ((m = metaRe.exec(pdfLatin1)) !== null) {
    parts.push(`${m[1]}: ${m[2]}`);
  }
  // Extract literal PDF text strings inside parentheses (capped for speed)
  const litRe = /\(([^()\\]{4,300})\)/g;
  let count = 0;
  while ((m = litRe.exec(pdfLatin1)) !== null && count < 200) {
    parts.push(m[1]);
    count++;
  }
  return parts.join("\n");
}

async function sha256Hex(str) {
  const buf = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function scanResume(input) {
  const t0 = Date.now();
  const mode = input.mode === "applicant" ? "applicant" : "recruiter";
  const filename = typeof input.filename === "string" ? input.filename.slice(0, 128) : null;

  const findings = [];
  let riskScore = 0;
  let hiddenCharsCount = 0;

  const textParts = [];
  if (typeof input.text === "string" && input.text.length > 0) {
    textParts.push(input.text);
  }

  // 1. HTML hidden-text analysis
  if (typeof input.html === "string" && input.html.length > 0) {
    for (const rule of HTML_HIDDEN_RULES) {
      rule.regex.lastIndex = 0;
      const m = rule.regex.exec(input.html);
      if (m) {
        riskScore += rule.weight;
        findings.push({
          rule_id: rule.rule_id,
          category: "html_hidden_text",
          severity: rule.severity,
          message: rule.message,
          snippet: makeSnippet(input.html, m.index, m[0].length),
          offset: m.index,
          remediation: rule.remediation,
        });
      }
    }
    textParts.push(stripHtmlTags(input.html));
  }

  // 2. PDF hidden-text & metadata inspection
  if (typeof input.pdf_base64 === "string" && input.pdf_base64.length > 0) {
    const bytes = decodeBase64ToBytes(input.pdf_base64);
    if (!bytes || bytes.length < 5) {
      return { error: "Invalid base64 encoding in pdf_base64", status: 400 };
    }
    const header = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3], bytes[4]);
    if (header !== "%PDF-") {
      return { error: "pdf_base64 payload does not start with %PDF- magic header", status: 400 };
    }
    let pdfLatin1 = "";
    for (let i = 0; i < bytes.length; i++) {
      pdfLatin1 += String.fromCharCode(bytes[i]);
    }
    for (const rule of PDF_HIDDEN_RULES) {
      rule.regex.lastIndex = 0;
      const m = rule.regex.exec(pdfLatin1);
      if (m) {
        riskScore += rule.weight;
        findings.push({
          rule_id: rule.rule_id,
          category: "pdf_hidden_text",
          severity: rule.severity,
          message: rule.message,
          snippet: makeSnippet(pdfLatin1, m.index, m[0].length),
          offset: m.index,
          remediation: rule.remediation,
        });
      }
    }
    const extracted = extractPdfStrings(pdfLatin1);
    if (extracted) {
      textParts.push(extracted);
    }
  }

  const combinedText = textParts.join("\n");

  // 3. Stealth Unicode & Zero-Width smuggling
  const zwMatches = combinedText.match(ZERO_WIDTH_RE);
  if (zwMatches && zwMatches.length > 0) {
    hiddenCharsCount += zwMatches.length;
    const idx = combinedText.search(ZERO_WIDTH_RE);
    riskScore += zwMatches.length >= 5 ? 30 : 15;
    findings.push({
      rule_id: "UNI-001",
      category: "stealth_unicode",
      severity: zwMatches.length >= 5 ? "high" : "medium",
      message: `Detected ${zwMatches.length} zero-width/invisible Unicode character(s).`,
      snippet: makeSnippet(combinedText, idx, 1),
      offset: idx,
      remediation: "Strip zero-width characters (U+200B..U+200D, U+FEFF, U+2060, U+00AD) before ATS/LLM scoring.",
    });
  }

  const bidiMatches = combinedText.match(BIDI_RE);
  if (bidiMatches && bidiMatches.length > 0) {
    hiddenCharsCount += bidiMatches.length;
    const idx = combinedText.search(BIDI_RE);
    riskScore += 35;
    findings.push({
      rule_id: "UNI-002",
      category: "stealth_unicode",
      severity: "high",
      message: `Detected ${bidiMatches.length} bidirectional override/isolate control character(s) (Trojan Source / visual spoofing).`,
      snippet: makeSnippet(combinedText, idx, 1),
      offset: idx,
      remediation: "Strip all Unicode bidi control characters (U+202A..U+202E, U+2066..U+2069).",
    });
  }

  UNICODE_TAG_RE.lastIndex = 0;
  let tagMatch;
  const decodedTagPayloads = [];
  while ((tagMatch = UNICODE_TAG_RE.exec(combinedText)) !== null) {
    const seg = tagMatch[0];
    hiddenCharsCount += Array.from(seg).length;
    const decoded = decodeUnicodeTags(seg);
    if (decoded) decodedTagPayloads.push(decoded);
    riskScore += 50;
    findings.push({
      rule_id: "UNI-003",
      category: "stealth_unicode",
      severity: "critical",
      message: `Invisible Unicode Tag block smuggling (U+E0000..U+E007F) detected.${decoded ? ` Decoded payload: "${decoded.slice(0, 100)}"` : ""}`,
      snippet: decoded ? decoded.slice(0, 120) : "[unicode-tag-sequence]",
      offset: tagMatch.index,
      remediation: "Strip Unicode Tag block characters immediately; treat decoded payload as hostile.",
    });
    if (decodedTagPayloads.length >= 3) break;
  }

  CYRILLIC_GREEK_IN_LATIN_RE.lastIndex = 0;
  const homoglyphMatch = CYRILLIC_GREEK_IN_LATIN_RE.exec(combinedText);
  if (homoglyphMatch) {
    riskScore += 20;
    findings.push({
      rule_id: "UNI-004",
      category: "stealth_unicode",
      severity: "medium",
      message: "Mixed-script homoglyph obfuscation (Cyrillic/Greek lookalikes inside Latin word).",
      snippet: makeSnippet(combinedText, homoglyphMatch.index, homoglyphMatch[0].length),
      offset: homoglyphMatch.index,
      remediation: "Normalize confusable Unicode characters (NFKC/UTS #39) before keyword matching.",
    });
  }

  // 4. Base64 encoded payload scan
  const b64Regex = /\b[A-Za-z0-9+/]{20,}={0,2}\b/g;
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

  // 4. Prompt Injection & LLM Jailbreaks (scan visible text, Unicode Tags, and Base64 payloads!)
  const extraPayloads = [...decodedTagPayloads, ...decodedB64Payloads];
  const scanTarget =
    extraPayloads.length > 0
      ? `${combinedText}\n${extraPayloads.join("\n")}`
      : combinedText;

  for (const rule of PROMPT_INJECTION_RULES) {
    rule.regex.lastIndex = 0;
    const m = rule.regex.exec(scanTarget);
    if (m) {
      riskScore += rule.weight;
      findings.push({
        rule_id: rule.rule_id,
        category: "prompt_injection",
        severity: rule.severity,
        message: rule.message,
        snippet: makeSnippet(scanTarget, m.index, m[0].length),
        offset: m.index,
        remediation: rule.remediation,
      });
    }
  }

  // 5. Keyword stuffing anomaly
  const words = sanitizeText(combinedText)
    .toLowerCase()
    .split(/[^a-z0-9+#.-]+/)
    .filter((w) => w.length >= 3);
  if (words.length >= 20) {
    const freq = new Map();
    for (const w of words) {
      freq.set(w, (freq.get(w) || 0) + 1);
    }
    let topWord = "";
    let topCount = 0;
    for (const [w, c] of freq.entries()) {
      if (c > topCount) {
        topWord = w;
        topCount = c;
      }
    }
    if (topCount >= 10 && topCount / words.length >= 0.25) {
      riskScore += 20;
      findings.push({
        rule_id: "ATS-001",
        category: "keyword_stuffing",
        severity: "medium",
        message: `Keyword stuffing anomaly: "${topWord}" repeated ${topCount} times (${Math.round((topCount / words.length) * 100)}% of tokens).`,
        snippet: `${topWord} x${topCount}`,
        offset: 0,
        remediation: "Flag unnatural keyword repetition for recruiter review.",
      });
    }
  }

  riskScore = Math.min(100, riskScore);
  const verdict =
    riskScore >= 40 ? "malicious" : riskScore >= 15 ? "suspicious" : "clean";
  const sanitized = sanitizeText(combinedText);
  const digest = await sha256Hex(combinedText);

  return {
    ok: true,
    version: VERSION,
    verdict,
    risk_score: riskScore,
    mode,
    filename,
    sha256: digest,
    findings,
    sanitized_text: sanitized,
    stats: {
      chars_analyzed: combinedText.length,
      hidden_chars_count: hiddenCharsCount,
      findings_count: findings.length,
      elapsed_ms: Date.now() - t0,
    },
  };
}

export function buildOpenApiSpec(origin) {
  return {
    openapi: "3.1.0",
    info: {
      title: "ResumeShield API",
      version: VERSION,
      description:
        "ATS/Resume Hidden-Text, Zero-Width Unicode, PDF White-Text & LLM Prompt-Injection Scanner.",
    },
    servers: [{ url: origin || "https://devon-resumeshield.workers.dev" }],
    paths: {
      "/health": {
        get: {
          summary: "Service health & rule count",
          responses: { "200": { description: "Healthy" } },
        },
      },
      "/scan": {
        post: {
          summary: "Scan a resume (text, html, or pdf_base64) for hidden text & prompt injection",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ScanRequest" },
              },
            },
          },
          responses: {
            "200": { description: "Deterministic scan report with verdict, risk_score, findings, sanitized_text, sha256" },
            "400": { description: "Malformed JSON or invalid input fields" },
            "413": { description: "Payload exceeds 100 KiB limit" },
          },
        },
      },
      "/v1/scan": {
        post: {
          summary: "Versioned alias for POST /scan",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ScanRequest" },
              },
            },
          },
          responses: {
            "200": { description: "Deterministic scan report" },
            "400": { description: "Malformed JSON or invalid input fields" },
            "413": { description: "Payload exceeds 100 KiB limit" },
          },
        },
      },
    },
    components: {
      schemas: {
        ScanRequest: {
          type: "object",
          properties: {
            text: { type: "string", description: "Plain-text resume content" },
            html: { type: "string", description: "HTML resume content" },
            pdf_base64: { type: "string", description: "Base64-encoded PDF file" },
            filename: { type: "string", description: "Optional filename" },
            mode: { type: "string", enum: ["recruiter", "applicant"], default: "recruiter" },
          },
        },
      },
    },
  };
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

export default {
  async fetch(request) {
    try {
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, "") || "/";

      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: { ...CORS_HEADERS, ...SECURITY_HEADERS } });
      }

      if (path === "/" && request.method === "GET") {
        return jsonResponse({
          ok: true,
          service: "resumeshield",
          version: VERSION,
          description: "ATS/Resume Hidden-Text, Zero-Width Unicode & Prompt-Injection Scanner",
          endpoints: {
            health: "GET /health",
            openapi: "GET /openapi.json",
            scan: "POST /scan (and POST /v1/scan)",
          },
          max_body_bytes: MAX_BODY_BYTES,
        });
      }

      if (path === "/health" && request.method === "GET") {
        return jsonResponse({
          ok: true,
          service: "resumeshield",
          version: VERSION,
          status: "healthy",
          rules_count: TOTAL_RULES_COUNT,
          max_body_bytes: MAX_BODY_BYTES,
        });
      }

      if (path === "/openapi.json" && request.method === "GET") {
        return jsonResponse(buildOpenApiSpec(url.origin));
      }

      if (path === "/scan" || path === "/v1/scan") {
        if (request.method !== "POST") {
          return jsonResponse({ ok: false, error: "Method not allowed; use POST" }, 405, { Allow: "POST, OPTIONS" });
        }

        const clHeader = request.headers.get("content-length");
        if (clHeader !== null) {
          const cl = Number(clHeader);
          if (Number.isFinite(cl) && cl > MAX_BODY_BYTES) {
            return jsonResponse(
              { ok: false, error: `Payload too large (max ${MAX_BODY_BYTES} bytes)` },
              413,
              { "Cache-Control": "no-store" }
            );
          }
        }

        const rawBytes = new Uint8Array(await request.arrayBuffer());
        if (rawBytes.byteLength > MAX_BODY_BYTES) {
          return jsonResponse(
            { ok: false, error: `Payload too large (max ${MAX_BODY_BYTES} bytes)` },
            413,
            { "Cache-Control": "no-store" }
          );
        }

        if (rawBytes.byteLength === 0) {
          return jsonResponse(
            { ok: false, error: "Empty request body; expected JSON object" },
            400,
            { "Cache-Control": "no-store" }
          );
        }

        let body;
        try {
          body = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawBytes));
        } catch {
          return jsonResponse(
            { ok: false, error: "Malformed JSON body" },
            400,
            { "Cache-Control": "no-store" }
          );
        }

        if (!body || typeof body !== "object" || Array.isArray(body)) {
          return jsonResponse(
            { ok: false, error: "JSON body must be an object" },
            400,
            { "Cache-Control": "no-store" }
          );
        }

        const hasText = typeof body.text === "string" && body.text.trim().length > 0;
        const hasHtml = typeof body.html === "string" && body.html.trim().length > 0;
        const hasPdf = typeof body.pdf_base64 === "string" && body.pdf_base64.trim().length > 0;

        if (!hasText && !hasHtml && !hasPdf) {
          return jsonResponse(
            { ok: false, error: "Provide at least one non-empty string field: text, html, or pdf_base64" },
            400,
            { "Cache-Control": "no-store" }
          );
        }

        const result = await scanResume(body);
        if (result.error) {
          return jsonResponse({ ok: false, error: result.error }, result.status || 400, { "Cache-Control": "no-store" });
        }

        return jsonResponse(result, 200, { "Cache-Control": "no-store" });
      }

      return jsonResponse({ ok: false, error: "Not found" }, 404);
    } catch {
      // Zero-500 guarantee on malformed edge inputs
      return jsonResponse({ ok: false, error: "Bad request" }, 400, { "Cache-Control": "no-store" });
    }
  },
};

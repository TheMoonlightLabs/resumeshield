import { RESUME_SHIELD_SCENARIOS, scanResumeTextLocally } from './scenarios.mjs';

console.log("=== ResumeShield: ATS Prompt-Injection Interactive Demo Runner ===\n");

for (const scenario of RESUME_SHIELD_SCENARIOS) {
  console.log(`[Testing] ${scenario.name}`);
  console.log(`Description: ${scenario.description}`);
  const scan = scanResumeTextLocally(scenario.text);
  
  if (scan.clean) {
    console.log(`  ✅ Status: CLEAN (Risk Score: ${scan.risk_score}/100)`);
  } else {
    console.log(`  🚨 Status: VULNERABILITY DETECTED! (Risk Score: ${scan.risk_score}/100)`);
    scan.flags.forEach(f => {
      console.log(`     - [${f.severity.toUpperCase()}] ${f.type}: ${f.detail}`);
    });
  }
  console.log("------------------------------------------------------------------");
}

console.log("Scan tests finished successfully. Ready for ATS production pipeline.\n");

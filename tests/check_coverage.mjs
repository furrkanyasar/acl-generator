/**
 * Zero-Dependency Built-In V8 Precise Coverage Gate (Node.js >= 20)
 * Uses Node's native `node:inspector/promises` Profiler API to measure exact V8 line and
 * function coverage across `src/core/` while running the genuine release gate (`runReleaseGate`).
 * Fails closed if any assertion fails OR coverage drops below configured thresholds.
 */

import { Session } from 'node:inspector/promises';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const MIN_LINE_COVERAGE = Number(process.env.MIN_CORE_LINE_COV || 80);
const MIN_FUNC_COVERAGE = Number(process.env.MIN_CORE_FUNC_COV || 85);

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const coreRootUrl = pathToFileURL(path.join(repoRoot, 'src', 'core')).href + '/';

function computeLineOffsets(source) {
  const offsets = [0];
  for (let i = 0; i < source.length; i++) {
    if (source[i] === '\n') offsets.push(i + 1);
  }
  return offsets;
}

function offsetToLine(offsets, pos) {
  let lo = 0;
  let hi = offsets.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (offsets[mid] <= pos) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(0, hi);
}

async function main() {
  const session = new Session();
  session.connect();

  await session.post('Profiler.enable');
  await session.post('Profiler.startPreciseCoverage', {
    callCount: true,
    detailed: true
  });

  const { runReleaseGate, formatScorecard } = await import('../run_all_release_tests.js');
  const gate = runReleaseGate();

  const { result: scripts } = await session.post('Profiler.takePreciseCoverage');
  await session.post('Profiler.stopPreciseCoverage');
  await session.post('Profiler.disable');
  session.disconnect();

  const coreScripts = scripts.filter(s => s.url && s.url.startsWith(coreRootUrl));
  if (coreScripts.length === 0) {
    console.error('[COVERAGE-ERROR] No src/core/*.js scripts were captured by V8 Profiler.');
    process.exitCode = 1;
    return;
  }

  let totalLines = 0;
  let coveredLines = 0;
  let totalFuncs = 0;
  let coveredFuncs = 0;

  console.log('==================================================================');
  console.log('  V8 PRECISE COVERAGE REPORT (src/core/**)');
  console.log('==================================================================');

  for (const script of coreScripts.sort((a, b) => a.url.localeCompare(b.url))) {
    const filePath = fileURLToPath(script.url);
    const relPath = path.relative(repoRoot, filePath).replace(/\\/g, '/');
    const source = readFileSync(filePath, 'utf8');
    const lines = source.split('\n');
    const offsets = computeLineOffsets(source);

    // Track per-line execution count (default: null = non-executable/comment/blank)
    const lineHit = new Array(lines.length).fill(null);

    // Mark top-level & function ranges; innermost range count wins (V8 nested ranges are outer-before-inner)
    let fileFuncs = 0;
    let fileCoveredFuncs = 0;

    for (const fn of script.functions) {
      if (fn.functionName !== '') {
        fileFuncs++;
        const fnCalled = fn.ranges.some(r => r.count > 0);
        if (fnCalled) fileCoveredFuncs++;
      }
      for (const range of fn.ranges) {
        const startLine = offsetToLine(offsets, range.startOffset);
        const endLine = offsetToLine(offsets, Math.max(range.startOffset, range.endOffset - 1));
        for (let ln = startLine; ln <= endLine; ln++) {
          const trimmed = (lines[ln] || '').trim();
          if (
            !trimmed ||
            trimmed.startsWith('//') ||
            trimmed.startsWith('/*') ||
            trimmed.startsWith('*') ||
            trimmed.startsWith('*/') ||
            trimmed === '{' ||
            trimmed === '}' ||
            trimmed === '};' ||
            trimmed === '];' ||
            trimmed === ');'
          ) {
            continue;
          }
          lineHit[ln] = range.count > 0;
        }
      }
    }

    const fileTotalLines = lineHit.filter(v => v !== null).length;
    const fileCoveredLines = lineHit.filter(v => v === true).length;
    const linePct = fileTotalLines > 0 ? (fileCoveredLines / fileTotalLines) * 100 : 100;
    const funcPct = fileFuncs > 0 ? (fileCoveredFuncs / fileFuncs) * 100 : 100;

    totalLines += fileTotalLines;
    coveredLines += fileCoveredLines;
    totalFuncs += fileFuncs;
    coveredFuncs += fileCoveredFuncs;

    console.log(
      `${relPath.padEnd(36, ' ')} Lines: ${String(fileCoveredLines).padStart(3)}/${String(fileTotalLines).padEnd(3)} (${linePct.toFixed(1).padStart(5)}%) | Funcs: ${String(fileCoveredFuncs).padStart(2)}/${String(fileFuncs).padEnd(2)} (${funcPct.toFixed(1).padStart(5)}%)`
    );
  }

  const overallLinePct = totalLines > 0 ? (coveredLines / totalLines) * 100 : 0;
  const overallFuncPct = totalFuncs > 0 ? (coveredFuncs / totalFuncs) * 100 : 0;

  console.log('------------------------------------------------------------------');
  console.log(
    `OVERALL src/core COVERAGE:           Lines: ${coveredLines}/${totalLines} (${overallLinePct.toFixed(1)}%, min ${MIN_LINE_COVERAGE}%) | Funcs: ${coveredFuncs}/${totalFuncs} (${overallFuncPct.toFixed(1)}%, min ${MIN_FUNC_COVERAGE}%)`
  );
  console.log('==================================================================');

  if (gate.totalFailed > 0) {
    console.error(formatScorecard(gate));
    console.error(`[COVERAGE-GATE-FAIL] Release gate had ${gate.totalFailed} failure(s).`);
    process.exitCode = 1;
    return;
  }

  if (overallLinePct < MIN_LINE_COVERAGE || overallFuncPct < MIN_FUNC_COVERAGE) {
    console.error(
      `[COVERAGE-GATE-FAIL] Coverage below threshold (line=${overallLinePct.toFixed(1)}% < ${MIN_LINE_COVERAGE}% or func=${overallFuncPct.toFixed(1)}% < ${MIN_FUNC_COVERAGE}%).`
    );
    process.exitCode = 1;
    return;
  }

  console.log(`[COVERAGE-GATE-PASS] Gate assertions ${gate.totalPassed}/${gate.totalRun} & V8 coverage thresholds satisfied.`);
}

main().catch((err) => {
  console.error('[COVERAGE-CRASH]', err);
  process.exitCode = 1;
});

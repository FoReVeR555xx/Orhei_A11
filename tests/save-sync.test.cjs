const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');

async function testSaveQueueSerializesAndCoalesces() {
  const start = html.indexOf('function pushCloudStateNow(){');
  const end = html.indexOf('\nconst PENDING_SYNC_KEY=', start);
  assert.ok(start >= 0 && end > start, 'pushCloudStateNow must exist');
  const queueSource = html.slice(start, end);

  let active = 0;
  let maxActive = 0;
  let attempts = 0;
  let failuresRemaining = 0;
  const context = {
    cloudSaveDirty: false,
    cloudSavePromise: null,
    SUPABASE_MAX_ATTEMPTS: 3,
    supabaseRetryNoticeShown: false,
    waitForSupabaseRetry: () => Promise.resolve(),
    setRealtimeIndicator: () => {},
    supabaseConnectionError: () => new Error('wrapped'),
    pushCloudStateAttempt: async () => {
      active++;
      maxActive = Math.max(maxActive, active);
      attempts++;
      await new Promise(resolve => setTimeout(resolve, 10));
      active--;
      if (failuresRemaining-- > 0) throw new Error('temporary failure');
      return true;
    },
    setTimeout: callback => { setImmediate(callback); return 1; },
    console: { warn() {}, error() {} },
  };
  vm.createContext(context);
  vm.runInContext(queueSource, context);

  const first = vm.runInContext('pushCloudStateNow()', context);
  await new Promise(resolve => setTimeout(resolve, 2));
  const second = vm.runInContext('pushCloudStateNow()', context);
  const [firstResult, secondResult] = await Promise.all([first, second]);
  assert.equal(firstResult, true);
  assert.equal(secondResult, true);
  assert.equal(maxActive, 1, 'cloud saves must never overlap');
  assert.equal(attempts, 2, 'a change during a save must cause a follow-up pass');

  failuresRemaining = 2;
  attempts = 0;
  const retryResult = await vm.runInContext('pushCloudStateNow()', context);
  assert.equal(retryResult, true);
  assert.equal(attempts, 3, 'transient failures must be retried up to the configured limit');
}



function testPendingQueueUsesConnectionEventsAndManualRetry() {
  assert.ok(html.includes('function resumePendingSyncOnConnectionEvent()'), 'connection event resume handler must exist');
  assert.ok(html.includes('pendingSyncConnectionEventQueued=true'), 'a connection event received during an active send must not be lost');
  assert.ok(html.includes("window.addEventListener('online'"), 'browser online event must trigger a retry');
  assert.ok(html.includes("window.addEventListener('focus',resumePendingSyncOnConnectionEvent)"), 'returning to the tab must re-check connectivity');
  assert.ok(html.includes("document.addEventListener('visibilitychange'"), 'making the tab visible must re-check connectivity');
  assert.ok(html.includes("if(status==='SUBSCRIBED'){realtimeConnectionReady=true"), 'Supabase subscription recovery must trigger queued sync');
  assert.ok(html.includes('if(realtimeConnectionReady)flushPendingSync(false);else startRealtimeSync()'), 'queued sync must wait for a restored Supabase channel when needed');
  assert.ok(html.includes('async function retryPendingSyncNow(button)'), 'manual retry handler must exist');
  assert.ok(html.includes('onclick="retryPendingSyncNow(this)"'), 'retry button must call the manual handler');
  assert.doesNotMatch(html, /pendingSyncRetryTimer|pendingSyncBackoffMs|schedulePendingSyncRetry/, 'pending queue must not use retry timers or timer backoff');
  assert.doesNotMatch(html, /setInterval\(\(\)=>\{if\(state\.user&&readPendingSync\(\)\.length/, 'pending queue must not use a periodic watchdog');
  assert.ok(html.includes('Повторная отправка запускается при событии восстановления интернет-соединения'), 'sync details must explain event-driven retries');
}

function testSaveStartsImmediatelyAndUsesCachedSession() {
  assert.ok(html.includes("supabaseClient.auth.getSession()"), 'save must use the cached Supabase session');
  assert.ok(!html.includes("supabaseClient.auth.getUser();\n  if(userError)"), 'save must not perform a getUser network round-trip each time');
  const start = html.indexOf('function pushCloudState(){');
  const end = html.indexOf('\nfunction resumePendingSyncOnConnectionEvent()', start);
  assert.ok(start >= 0 && end > start, 'immediate pushCloudState must exist');
  const source = html.slice(start, end);
  assert.ok(source.includes('Promise.resolve().then(async()=>{'), 'save should start on the next microtask');
  assert.doesNotMatch(source, /setTimeout\s*\(/, 'save kickoff must not wait for a debounce timer');
  assert.ok(source.includes('await pushCloudStateNow()'), 'save kickoff must call cloud sync');
}

function testJsonSectionConflictDetection() {
  const start = html.indexOf('function findCloudMergeConflict(');
  const end = html.indexOf('let lastCloudServicesJson=null;', start);
  assert.ok(start >= 0 && end > start, 'JSON conflict detector must exist');
  const context = { stableCloudStringify: value => JSON.stringify(value) };
  vm.createContext(context);
  vm.runInContext(html.slice(start, end), context);
  const sameDocumentConflict = vm.runInContext(
    "findCloudMergeConflict([{id:'a',status:'new'}],[{id:'a',status:'remote'}],[{id:'a',status:'local'}],'siteSettings.productOrders')",
    context,
  );
  assert.ok(String(sameDocumentConflict).includes('id=a'));
  const independentDocuments = vm.runInContext(
    "findCloudMergeConflict([{id:'a',status:'new'},{id:'b',status:'new'}],[{id:'a',status:'remote'},{id:'b',status:'new'}],[{id:'a',status:'new'},{id:'b',status:'local'}],'siteSettings.productOrders')",
    context,
  );
  assert.equal(independentDocuments, null);
}

function testNormalizedCollectionsUseConflictChecks() {
  assert.ok(html.includes('Конфликт ${kind} ${id}'));
  assert.ok(html.includes('is unknown: the local list may be incomplete'));
  assert.doesNotMatch(html, /else if\(previousItems===null\)\s*\{/);
}

function testRemoteRefreshProtectsLocalEdits() {
  const start = html.indexOf('function applyRemoteSectionsWithoutOverwritingLocal(');
  const end = html.indexOf('\nasync function refreshCloudStateSafely', start);
  assert.ok(start >= 0 && end > start, 'safe remote refresh helper must exist');
  const context = {
    localMutationVersion: 2,
    lastCloudStatePayload: { siteSettings: { value: 'server-old' }, announcements: [] },
    state: { siteSettings: { value: 'local-unsaved' }, announcements: [] },
    stableCloudStringify: value => JSON.stringify(value),
  };
  vm.createContext(context);
  vm.runInContext('function cloudSafeState(){ return state; }\n' + html.slice(start, end), context);

  const applied = vm.runInContext(
    "applyRemoteSectionsWithoutOverwritingLocal({siteSettings:{value:'server-new'},announcements:[{id:'notice-1'}]},2)",
    context,
  );
  assert.deepEqual(Array.from(applied), ['announcements']);
  assert.equal(context.state.siteSettings.value, 'local-unsaved');
  assert.equal(context.state.announcements.length, 1);

  const stale = vm.runInContext(
    "applyRemoteSectionsWithoutOverwritingLocal({siteSettings:{value:'stale'}},1)",
    context,
  );
  assert.equal(stale.length, 0, 'responses from before a local save must be ignored');
  assert.equal(context.state.siteSettings.value, 'local-unsaved');
}

(async () => {
  await testSaveQueueSerializesAndCoalesces();
  testRemoteRefreshProtectsLocalEdits();
  testPendingQueueUsesConnectionEventsAndManualRetry();
testSaveStartsImmediatelyAndUsesCachedSession();
  testNormalizedCollectionsUseConflictChecks();
  testJsonSectionConflictDetection();
  console.log('PASS: save queue serialization, safe refresh, and connection-event/manual pending retry tests.');
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});

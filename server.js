/**
 * OpenClaw API Proxy Server
 *
 * SETUP:
 *   1. Fill in your credentials in the .env file (same folder as this file)
 *   2. Run: node server.js
 *   3. Team members open http://YOUR_PC_IP:3747 in their browser
 *
 * Credentials are stored in .env (server-side only).
 * AdMob OAuth tokens are stored in tokens.json (auto-refreshed when expired).
 */

const http   = require('http');
const https  = require('https');
const crypto = require('crypto');
const fs     = require('fs');
const path   = require('path');
const os     = require('os');

// ── NEW: Security Dependencies ────────────────────────────────────────────────
const mongoose = require('mongoose');
const bcrypt   = require('bcryptjs');
const cookie   = require('cookie');

// ── Load .env ─────────────────────────────────────────────────────────────────
function loadEnv() {
  const envPath = path.join(__dirname, '.env');
  if (!fs.existsSync(envPath)) {
    console.warn('⚠  .env file not found — using environment variables only.');
    console.warn('   Create a .env file in the same folder as server.js to configure credentials.');
    return;
  }
  let loaded = 0;
  fs.readFileSync(envPath, 'utf8').split('\n').forEach(line => {
    const t = line.trim();
    if (!t || t.startsWith('#')) return;
    const i = t.indexOf('=');
    if (i < 0) return;
    const k = t.slice(0, i).trim(), v = t.slice(i + 1).trim();
    if (!process.env[k]) { process.env[k] = v; loaded++; }
  });
  console.log(`✓  Loaded ${loaded} settings from .env`);
}
loadEnv();

const PORT                = parseInt(process.env.PORT || '3747');
const MINT_API_KEY        = process.env.MINTEGRAL_API_KEY     || '';
const MINT_ACCESS_KEY     = process.env.MINTEGRAL_ACCESS_KEY  || '';
const ADMOB_CLIENT_ID     = process.env.ADMOB_CLIENT_ID       || '';
const ADMOB_CLIENT_SECRET = process.env.ADMOB_CLIENT_SECRET   || '';
const ADMOB_PUBLISHER_ID  = process.env.ADMOB_PUBLISHER_ID    || '';
const ANTHROPIC_API_KEY   = process.env.ANTHROPIC_API_KEY     || '';
const MONGODB_URI         = process.env.MONGODB_URI           || '';
const SESSION_SECRET      = process.env.SESSION_SECRET        || 'default_secret';

// ── Token file ────────────────────────────────────────────────────────────────
const TOKENS_FILE = path.join(__dirname, 'tokens.json');
function loadTokens() {
  try { if (fs.existsSync(TOKENS_FILE)) return JSON.parse(fs.readFileSync(TOKENS_FILE, 'utf8')); }
  catch(e) { console.error('tokens.json read error:', e.message); }
  return {};
}
function saveTokens(t) {
  try { fs.writeFileSync(TOKENS_FILE, JSON.stringify(t, null, 2)); }
  catch(e) { console.error('tokens.json write error:', e.message); }
}
let TOKENS = loadTokens();

// ── AdMob token — auto-refresh ────────────────────────────────────────────────
async function getAdMobToken() {
  if (TOKENS.accessToken && TOKENS.expiresAt && Date.now() < TOKENS.expiresAt - 300000)
    return TOKENS.accessToken;
  if (!TOKENS.refreshToken) return null;
  console.log('[Auth] Refreshing AdMob token...');
  const params = new URLSearchParams({ client_id:ADMOB_CLIENT_ID, client_secret:ADMOB_CLIENT_SECRET, refresh_token:TOKENS.refreshToken, grant_type:'refresh_token' }).toString();
  try {
    const r = await httpsRequest({ hostname:'oauth2.googleapis.com', path:'/token', method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded','Content-Length':Buffer.byteLength(params)} }, params);
    if (r.body.access_token) {
      TOKENS.accessToken = r.body.access_token;
      TOKENS.expiresAt   = Date.now() + (r.body.expires_in||3600)*1000;
      saveTokens(TOKENS);
      console.log('[Auth] ✓ Token refreshed');
      return TOKENS.accessToken;
    }
    console.error('[Auth] Refresh failed:', JSON.stringify(r.body));
    return null;
  } catch(e) { console.error('[Auth] Refresh error:', e.message); return null; }
}

// ── NEW: MongoDB & User Model ─────────────────────────────────────────────────
if (MONGODB_URI) {
  mongoose.connect(MONGODB_URI)
    .then(() => {
      console.log('✓  Connected to MongoDB');
      seedUsers();
    })
    .catch(err => console.error('✗  MongoDB connection error:', err));
} else {
  console.warn('⚠  MONGODB_URI not found in .env — login will not function.');
}

const userSchema = new mongoose.Schema({
  username: { type: String, unique: true, required: true },
  password: { type: String, required: true } // hashed
});
const User = mongoose.model('User', userSchema);

async function seedUsers() {
  try {
    // Drop collection to remove old indexes (like email_1) and start fresh
    const collections = await mongoose.connection.db.listCollections({ name: 'users' }).toArray();
    if (collections.length > 0) {
      await mongoose.connection.db.dropCollection('users');
      console.log('[Auth] Legacy users collection dropped.');
    }
    console.log('[Auth] Seeding default users...');
      const users = [
        { username: 'admin',   password: 'admin123' },
        { username: 'analyst', password: 'analyst123' },
        { username: 'manager', password: 'manager123' }
      ];
      for (const u of users) {
        const hashed = await bcrypt.hash(u.password, 10);
        await User.create({ username: u.username, password: hashed });
      }
      console.log('✓  Seeded 3 users');
  } catch (e) { console.error('Seed error:', e); }
}

// ── NEW: Auth Session Helper ──────────────────────────────────────────────────
// Simple in-memory session store (resets on server restart)
const SESSIONS = new Map();

function getSession(req) {
  const cookies = cookie.parse(req.headers.cookie || '');
  const sid = cookies.openclaw_session;
  if (!sid) return null;
  const session = SESSIONS.get(sid);
  if (!session) return null;
  // Optional: check expiry if needed
  return session;
}

function setSession(res, username) {
  const sid = crypto.randomBytes(32).toString('hex');
  SESSIONS.set(sid, { username, createdAt: Date.now() });
  res.setHeader('Set-Cookie', cookie.serialize('openclaw_session', sid, {
    httpOnly: true,
    maxAge: 60 * 60 * 24 * 7, // 1 week
    path: '/',
    sameSite: 'none',
    secure: true
  }));
}

function clearSession(res) {
  res.setHeader('Set-Cookie', cookie.serialize('openclaw_session', '', {
    httpOnly: true,
    maxAge: 0,
    path: '/'
  }));
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function setCORS(res) {
  res.setHeader('Access-Control-Allow-Origin', 'https://client.filestechnology.com');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Requested-With');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}

function httpsRequest(options, body) {
  return new Promise((resolve, reject) => {
    const req = https.request(options, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(d) }); }
        catch(e) { resolve({ status: res.statusCode, body: d }); }
      });
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function mintegralToken() {
  const ts    = Math.floor(Date.now()/1000).toString();
  const inner = crypto.createHash('md5').update(ts).digest('hex');
  const token = crypto.createHash('md5').update(MINT_API_KEY + inner).digest('hex');
  return { token, ts };
}

function formatDate(n) {
  const d = new Date(); d.setDate(d.getDate()+n);
  return d.toISOString().slice(0,10);
}

function ok(res, data)       { res.writeHead(200,{'Content-Type':'application/json'}); res.end(JSON.stringify(data)); }
function err(res, msg, c=500){ res.writeHead(c,  {'Content-Type':'application/json'}); res.end(JSON.stringify({error:msg})); }

// ── /config ───────────────────────────────────────────────────────────────────
async function handleConfig(res) {
  const token = await getAdMobToken();
  ok(res, {
    publisherId:     ADMOB_PUBLISHER_ID,
    admobReady:      !!token,
    mintegralReady:  !!(MINT_API_KEY && MINT_ACCESS_KEY),
    anthropicReady:  !!ANTHROPIC_API_KEY,
    hasRefreshToken: !!TOKENS.refreshToken,
  });
}

// ── /admob/auth-url ───────────────────────────────────────────────────────────
function handleAdMobAuthUrl(res) {
  if (!ADMOB_CLIENT_ID) return err(res, 'ADMOB_CLIENT_ID not set in .env', 400);
  const authUrl = 'https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({
    client_id: ADMOB_CLIENT_ID, redirect_uri: 'urn:ietf:wg:oauth:2.0:oob',
    response_type: 'code', access_type: 'offline', prompt: 'consent',
    scope: 'https://www.googleapis.com/auth/admob.readonly https://www.googleapis.com/auth/admob.report',
  });
  ok(res, { authUrl });
}

// ── /admob/token-exchange ─────────────────────────────────────────────────────
async function handleAdMobTokenExchange(body, res) {
  if (!body.code) return err(res, 'code required', 400);
  const params = new URLSearchParams({ code:body.code, client_id:ADMOB_CLIENT_ID, client_secret:ADMOB_CLIENT_SECRET, redirect_uri:'urn:ietf:wg:oauth:2.0:oob', grant_type:'authorization_code' }).toString();
  try {
    const r = await httpsRequest({ hostname:'oauth2.googleapis.com', path:'/token', method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded','Content-Length':Buffer.byteLength(params)} }, params);
    if (r.body.access_token) {
      TOKENS.accessToken  = r.body.access_token;
      TOKENS.refreshToken = r.body.refresh_token || TOKENS.refreshToken;
      TOKENS.expiresAt    = Date.now() + (r.body.expires_in||3600)*1000;
      saveTokens(TOKENS);
      console.log('[Auth] ✓ Tokens saved to tokens.json');
      ok(res, { success:true, message:'AdMob connected. All team members can now pull data.' });
    } else {
      err(res, JSON.stringify(r.body), 400);
    }
  } catch(e) { err(res, e.message); }
}

// ── /admob/report ─────────────────────────────────────────────────────────────
async function handleAdMobReport(q, res) {
  const at = await getAdMobToken();
  if (!at) return err(res, 'AdMob not authenticated. Complete OAuth setup.', 401);

  const [sy,sm,sd] = (q.startDate||formatDate(-7)).split('-').map(Number);
  const [ey,em,ed] = (q.endDate  ||formatDate(-1)).split('-').map(Number);
  const dr = { startDate:{year:sy,month:sm,day:sd}, endDate:{year:ey,month:em,day:ed} };

  const medBody = JSON.stringify({ reportSpec:{ dateRange:dr, dimensions:['DATE','APP','AD_SOURCE'], metrics:['ESTIMATED_EARNINGS','IMPRESSIONS','CLICKS','AD_REQUESTS','MATCHED_REQUESTS','OBSERVED_ECPM','MATCH_RATE'], sortConditions:[{dimension:'DATE',order:'DESCENDING'}] }});
  const netBody = JSON.stringify({ reportSpec:{ dateRange:dr, dimensions:['DATE','APP','AD_UNIT','FORMAT'], metrics:['ESTIMATED_EARNINGS','IMPRESSIONS','CLICKS','AD_REQUESTS','MATCHED_REQUESTS','IMPRESSION_RPM'], sortConditions:[{dimension:'DATE',order:'DESCENDING'}] }});
  const hdrs = b => ({'Authorization':`Bearer ${at}`,'Content-Type':'application/json','Content-Length':Buffer.byteLength(b)});
  const opts = (p,b) => ({hostname:'admob.googleapis.com',path:`/v1/accounts/${ADMOB_PUBLISHER_ID}/${p}`,method:'POST',headers:hdrs(b)});

  try {
    if (q.reportType==='network') {
      const r = await httpsRequest(opts('networkReport:generate',netBody),netBody);
      return ok(res,{type:'network',data:r.body});
    }
    const r = await httpsRequest(opts('mediationReport:generate',medBody),medBody);
    if (r.status===200) {
      console.log('[AdMob] Mediation rows:', Array.isArray(r.body)?r.body.filter(x=>x.row).length:0);
      return ok(res,{type:'mediation',data:r.body});
    }
    if (r.status===401) {
      TOKENS.expiresAt=0; saveTokens(TOKENS);
      const at2 = await getAdMobToken();
      if (at2) {
        const hdrs2 = b=>({'Authorization':`Bearer ${at2}`,'Content-Type':'application/json','Content-Length':Buffer.byteLength(b)});
        const r2 = await httpsRequest({...opts('mediationReport:generate',medBody),headers:hdrs2(medBody)},medBody);
        if (r2.status===200) return ok(res,{type:'mediation',data:r2.body});
      }
      return err(res,'Token expired and refresh failed',401);
    }
    console.log('[AdMob] Mediation failed ('+r.status+'), falling back to network');
    const fb = await httpsRequest(opts('networkReport:generate',netBody),netBody);
    return ok(res,{type:'network',data:fb.body});
  } catch(e) { err(res,e.message); }
}

// ── /admob/apps ───────────────────────────────────────────────────────────────
async function handleAdMobApps(res) {
  const at = await getAdMobToken();
  if (!at) return err(res,'AdMob not authenticated',401);
  try {
    const r = await httpsRequest({hostname:'admob.googleapis.com',path:`/v1/accounts/${ADMOB_PUBLISHER_ID}/apps?pageSize=200`,method:'GET',headers:{'Authorization':`Bearer ${at}`}});
    const apps = (r.body?.apps||[]).map(a=>({appId:a.appId,packageName:a.linkedAppInfo?.appStoreId||'',displayName:a.linkedAppInfo?.displayName||a.manualAppInfo?.displayName||a.appId,platform:a.platform||''}));
    ok(res,{apps});
  } catch(e) { err(res,e.message); }
}

// ── /admob/account ────────────────────────────────────────────────────────────
async function handleAdMobAccount(res) {
  const at = await getAdMobToken();
  if (!at) return err(res,'AdMob not authenticated',401);
  try {
    const r = await httpsRequest({hostname:'admob.googleapis.com',path:'/v1/accounts',method:'GET',headers:{'Authorization':`Bearer ${at}`}});
    ok(res,r.body);
  } catch(e) { err(res,e.message); }
}

// ── /mintegral/report ─────────────────────────────────────────────────────────
async function handleMintegralReport(q, res) {
  if (!MINT_API_KEY) return err(res,'Mintegral not configured in .env',400);
  const {token,ts} = mintegralToken();
  const params = new URLSearchParams({start_date:q.startDate||formatDate(-7),end_date:q.endDate||formatDate(-1),per_page:'200',page:'1',group_by:q.groupBy||'date,app_id'});
  try {
    const r = await httpsRequest({hostname:'ss-api.mintegral.com',path:`/api/v1/reports/data?${params}`,method:'GET',headers:{'access-key':MINT_ACCESS_KEY,'token':token,'timestamp':ts,'Content-Type':'application/json'}});
    ok(res,r.body);
  } catch(e) { err(res,e.message); }
}

// ── /mintegral/creatives ──────────────────────────────────────────────────────
async function handleMintegralCreatives(q, res) {
  if (!MINT_API_KEY) return err(res,'Mintegral not configured in .env',400);
  let rEnd   = q.endDate  ||formatDate(-1);
  let rStart = q.startDate||formatDate(-7);
  if (rEnd >= formatDate(0)) rEnd = formatDate(-1);
  if (Math.round((new Date(rEnd)-new Date(rStart))/86400000)>7)
    rStart = new Date(new Date(rEnd)-7*86400000).toISOString().slice(0,10);

  const bp = {start_time:rStart,end_time:rEnd,dimension_option:'Creative'};
  const mh = ()=>{const{token,ts}=mintegralToken();return{'access-key':MINT_ACCESS_KEY,'token':token,'timestamp':ts,'Content-Type':'application/json'};};

  try {
    // Step 1: trigger report generation
    const s1 = await httpsRequest({hostname:'ss-api.mintegral.com',path:'/api/v2/reports/data?'+new URLSearchParams({...bp,type:'1'}),method:'GET',headers:mh()});
    console.log('[Creatives v2] Step1 code:', s1.body?.code, '| msg:', s1.body?.msg||s1.body?.message);

    let ready = s1.body?.code===200||s1.body?.code==='200';

    // Poll up to 20 times with 3s delay (60s total) — Mintegral can be slow
    if (!ready) {
      console.log('[Creatives v2] Waiting for report generation...');
      for (let i=0; i<20; i++) {
        await new Promise(r=>setTimeout(r,3000));
        const p = await httpsRequest({hostname:'ss-api.mintegral.com',path:'/api/v2/reports/data?'+new URLSearchParams({...bp,type:'1'}),method:'GET',headers:mh()});
        console.log(`[Creatives v2] Poll ${i+1}/20: code=${p.body?.code}`);
        if (p.body?.code===200||p.body?.code==='200'){ready=true;break;}
      }
    }

    // Even if polling didn't confirm, try downloading anyway — sometimes type=2 works
    // even when type=1 reports not ready
    console.log('[Creatives v2] Attempting download (ready='+ready+')...');
    const tsv = await new Promise((resolve,reject)=>{
      const req=https.request({hostname:'ss-api.mintegral.com',path:'/api/v2/reports/data?'+new URLSearchParams({...bp,type:'2'}),method:'GET',headers:mh()},r=>{
        let d='';r.on('data',c=>d+=c);r.on('end',()=>resolve({status:r.statusCode,ct:r.headers['content-type']||'',body:d}));
      });
      req.on('error',reject);req.end();
    });

    console.log('[Creatives v2] Download status:', tsv.status, '| content-type:', tsv.ct, '| length:', tsv.body.length);

    // If we got JSON back it means not ready or error
    if (tsv.ct.includes('application/json')||tsv.body.trim().startsWith('{')) {
      let p;try{p=JSON.parse(tsv.body);}catch(e){p={raw:tsv.body};}
      console.log('[Creatives v2] Got JSON instead of TSV:', JSON.stringify(p).slice(0,200));
      // If truly not ready, tell dashboard to retry
      if (!ready) return ok(res,{code:202,message:'Report still generating on Mintegral — click Pull Creatives again in 10 seconds',rows:[],resolvedStart:rStart,resolvedEnd:rEnd});
      return ok(res,{code:p.code||0,message:p.message||p.msg||'error',rows:[],resolvedStart:rStart,resolvedEnd:rEnd,_raw:p});
    }
    const lines = tsv.body.split('\n').filter(l=>l.trim());
    if (lines.length<2) return ok(res,{code:200,message:'no data',rows:[],total_count:0,resolvedStart:rStart,resolvedEnd:rEnd});
    const hdrs = lines[0].split('\t').map(h=>h.trim().toLowerCase().replace(/\s+/g,'_').replace(/[()%]/g,''));
    const rows = lines.slice(1).map(line=>{const v=line.split('\t');const r={};hdrs.forEach((h,i)=>r[h]=v[i]!==undefined?v[i].trim():'');return r;});
    console.log('[Creatives v2] rows:',rows.length);
    ok(res,{code:200,message:'success',resolvedStart:rStart,resolvedEnd:rEnd,total_count:rows.length,rows,_headers:hdrs});
  } catch(e) { err(res,e.message); }
}

// ── /perapp/comparison ────────────────────────────────────────────────────────
async function handlePerAppComparison(q, res) {
  const at = await getAdMobToken();
  if (!at) return err(res,'AdMob not authenticated',401);
  if (!MINT_API_KEY) return err(res,'Mintegral not configured in .env',400);

  const start=q.startDate||formatDate(-7), end=q.endDate||formatDate(-1);
  const [sy,sm,sd]=start.split('-').map(Number), [ey,em,ed]=end.split('-').map(Number);
  const ah={'Authorization':`Bearer ${at}`,'Content-Type':'application/json'};
  const ab=JSON.stringify({reportSpec:{dateRange:{startDate:{year:sy,month:sm,day:sd},endDate:{year:ey,month:em,day:ed}},dimensions:['APP'],metrics:['ESTIMATED_EARNINGS','IMPRESSIONS','CLICKS','AD_REQUESTS','MATCHED_REQUESTS']}});
  const ao={hostname:'admob.googleapis.com',path:`/v1/accounts/${ADMOB_PUBLISHER_ID}/mediationReport:generate`,method:'POST',headers:{...ah,'Content-Length':Buffer.byteLength(ab)}};

  let ms=start.replace(/-/g,''),me=end.replace(/-/g,'');
  if (Math.round((new Date(end)-new Date(start))/86400000)>7) ms=new Date(new Date(end)-7*86400000).toISOString().slice(0,10).replace(/-/g,'');
  const {token,ts}=mintegralToken();
  const mo={hostname:'ss-api.mintegral.com',path:'/api/v1/reports/data?'+new URLSearchParams({start_date:ms,end_date:me,per_page:'200',page:'1',group_by:'offer_id'}),method:'GET',headers:{'access-key':MINT_ACCESS_KEY,'token':token,'timestamp':ts,'Content-Type':'application/json'}};

  try {
    const [appsR,admobR,mintR]=await Promise.all([
      httpsRequest({hostname:'admob.googleapis.com',path:`/v1/accounts/${ADMOB_PUBLISHER_ID}/apps?pageSize=200`,method:'GET',headers:ah}),
      httpsRequest(ao,ab),
      httpsRequest(mo),
    ]);

    const appIdToPkg={},appIdToName={};
    (appsR.body?.apps||[]).forEach(a=>{appIdToPkg[a.appId]=a.linkedAppInfo?.appStoreId||'';appIdToName[a.appId]=a.linkedAppInfo?.displayName||a.manualAppInfo?.displayName||a.appId;});

    const admobByPkg={};
    (Array.isArray(admobR.body)?admobR.body.filter(x=>x.row):[]).forEach(r=>{
      const appId=r.row?.dimensionValues?.APP?.value||'';
      const pkg=appIdToPkg[appId]||appId;
      const e=r.row?.metricValues?.ESTIMATED_EARNINGS;
      const rev=!e?0:e.decimal_value!==undefined?parseFloat(e.decimal_value)||0:parseFloat(e.microsValue)/1e6||0;
      if(!admobByPkg[pkg])admobByPkg[pkg]={revenue:0,impressions:0,displayName:appIdToName[appId]||pkg};
      admobByPkg[pkg].revenue+=rev;
      admobByPkg[pkg].impressions+=parseInt(r.row?.metricValues?.IMPRESSIONS?.integerValue||0);
    });

    const mintByPkg={};
    (Array.isArray(mintR.body?.data)?mintR.body.data:(mintR.body?.data?.lists||[])).forEach(r=>{
      const pkg=r.package_name||'';if(!pkg)return;
      if(!mintByPkg[pkg])mintByPkg[pkg]={spend:0,installs:0,offerNames:new Set()};
      mintByPkg[pkg].spend+=parseFloat(r.spend||r.cost||0);
      mintByPkg[pkg].installs+=parseInt(r.install||r.installs||0);
      if(r.offer_name)mintByPkg[pkg].offerNames.add(r.offer_name);
    });

    const comparison=[...new Set([...Object.keys(admobByPkg),...Object.keys(mintByPkg)])].map(pkg=>{
      const a=admobByPkg[pkg]||{revenue:0,impressions:0,displayName:''};
      const m=mintByPkg[pkg]||{spend:0,installs:0,offerNames:new Set()};
      return{packageName:pkg,displayName:a.displayName||[...(m.offerNames||[])][0]||pkg,admobRevenue:a.revenue,admobImps:a.impressions,mintSpend:m.spend,installs:m.installs,offerNames:[...(m.offerNames||[])],profit:a.revenue-m.spend,roas:m.spend>0?a.revenue/m.spend:null,cpi:m.installs>0?m.spend/m.installs:null};
    }).sort((a,b)=>b.admobRevenue-a.admobRevenue);

    ok(res,{code:200,start,end,comparison,_admobAppCount:(appsR.body?.apps||[]).length,_mintRowCount:(Array.isArray(mintR.body?.data)?mintR.body.data:(mintR.body?.data?.lists||[])).length});
  } catch(e) { err(res,e.message); }
}

// ── Shared conversation storage ───────────────────────────────────────────────
const CONV_FILE = path.join(__dirname, 'conversations.json');

function loadConversations() {
  try { if (fs.existsSync(CONV_FILE)) return JSON.parse(fs.readFileSync(CONV_FILE,'utf8')); }
  catch(e) { console.error('conversations.json read error:', e.message); }
  return { messages: [], lastId: 0 };
}

function saveConversations(conv) {
  try { fs.writeFileSync(CONV_FILE, JSON.stringify(conv, null, 2)); }
  catch(e) { console.error('conversations.json write error:', e.message); }
}

// GET /chat/messages?since=<lastId>  — returns messages after lastId
function handleGetMessages(q, res) {
  const conv   = loadConversations();
  const since  = parseInt(q.since || '0');
  const msgs   = conv.messages.filter(m => m.id > since);
  ok(res, { messages: msgs, lastId: conv.lastId });
}

// POST /chat/send — saves a user message and gets AI reply, stores both
async function handleChatSend(body, res) {
  const { message, sender, history } = body;
  if (!message || !sender) return err(res, 'message and sender required', 400);

  const conv = loadConversations();

  // Save user message
  const userMsg = {
    id:        ++conv.lastId,
    role:      'user',
    content:   message,
    sender,
    timestamp: new Date().toISOString(),
  };
  conv.messages.push(userMsg);
  saveConversations(conv);

  // Build messages array for Claude (use provided history for context)
  const claudeMessages = (history || []).concat([{ role:'user', content: message }]);

  // Call Claude
  const apiKey = ANTHROPIC_API_KEY;
  if (!apiKey) {
    // Save error as agent message
    const errMsg = { id:++conv.lastId, role:'assistant', content:'No Anthropic API key configured.', sender:'OpenClaw Agent', timestamp:new Date().toISOString() };
    conv.messages.push(errMsg); saveConversations(conv);
    return ok(res, { userMsg, agentMsg: errMsg });
  }

  try {
    const claudeBody = JSON.stringify({
      model:      'claude-sonnet-4-20250514',
      max_tokens: 1000,
      system:     body.system || 'You are OpenClaw, a mobile game UA and monetization analyst.',
      messages:   claudeMessages,
    });
    const result = await httpsRequest({
      hostname: 'api.anthropic.com', path: '/v1/messages', method: 'POST',
      headers: { 'x-api-key': apiKey, 'anthropic-version':'2023-06-01', 'content-type':'application/json', 'content-length': Buffer.byteLength(claudeBody) },
    }, claudeBody);

    const reply = result.body?.content?.map(b=>b.text||'').join('') || 'No response.';

    // Save agent reply
    const agentMsg = {
      id:        ++conv.lastId,
      role:      'assistant',
      content:   reply,
      sender:    'OpenClaw Agent',
      timestamp: new Date().toISOString(),
    };
    conv.messages.push(agentMsg);
    saveConversations(conv);

    ok(res, { userMsg, agentMsg });
  } catch(e) {
    const errMsg = { id:++conv.lastId, role:'assistant', content:'Error: '+e.message, sender:'OpenClaw Agent', timestamp:new Date().toISOString() };
    conv.messages.push(errMsg); saveConversations(conv);
    ok(res, { userMsg, agentMsg: errMsg });
  }
}

// POST /chat/clear — clears conversation history
function handleChatClear(res) {
  saveConversations({ messages: [], lastId: 0 });
  ok(res, { success: true });
}

// ── /anthropic/messages — proxy to Anthropic API ─────────────────────────────
async function handleAnthropicProxy(body, res) {
  if (!body || !body.messages) return err(res, 'messages required', 400);

  // Use server key from .env strictly
  const apiKey = ANTHROPIC_API_KEY;
  if (!apiKey) return err(res, 'No Anthropic API key — add ANTHROPIC_API_KEY to .env', 400);
  if (body._apiKey) delete body._apiKey; // ignore if sent

  const bodyStr = JSON.stringify(body);
  const options = {
    hostname: 'api.anthropic.com',
    path:     '/v1/messages',
    method:   'POST',
    headers: {
      'x-api-key':         apiKey,
      'anthropic-version': '2023-06-01',
      'content-type':      'application/json',
      'content-length':    Buffer.byteLength(bodyStr),
    },
  };

  try {
    const result = await httpsRequest(options, bodyStr);
    res.writeHead(result.status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(result.body));
  } catch(e) { err(res, e.message); }
}
// ── NEW: Login/Logout Handlers ────────────────────────────────────────────────
async function handleLogin(body, res) {
  const { username, password } = body;
  if (!username || !password) return err(res, 'Username and password required', 400);

  try {
    const user = await User.findOne({ username });
    if (!user) return err(res, 'Invalid username or password', 401);

    const match = await bcrypt.compare(password, user.password);
    if (!match) return err(res, 'Invalid username or password', 401);

    setSession(res, username);
    ok(res, { success: true, username });
  } catch (e) { err(res, 'Login error: ' + e.message); }
}

function handleLogout(res) {
  clearSession(res);
  ok(res, { success: true });
}

function handleSessionCheck(req, res) {
  const session = getSession(req);
  if (session) ok(res, { authenticated: true, username: session.username });
  else ok(res, { authenticated: false });
}

const server = http.createServer(async (req, res) => {
  setCORS(res);
  if (req.method==='OPTIONS'){res.writeHead(204);return res.end();}
  const parsed=new URL(req.url,'http://localhost'),p=parsed.pathname,q=Object.fromEntries(parsed.searchParams);
  let body={};
  if (req.method==='POST'){const raw=await new Promise(r=>{let d='';req.on('data',c=>d+=c);req.on('end',()=>r(d))});try{body=JSON.parse(raw);}catch(e){body={};}}

  if (p==='/' || p==='/dashboard') {
    // Serve the dashboard HTML file
    const htmlPath = path.join(__dirname, 'openclaw_dashboard.html');
    if (fs.existsSync(htmlPath)) {
      res.writeHead(200, {'Content-Type': 'text/html'});
      return res.end(fs.readFileSync(htmlPath));
    }
    res.writeHead(200, {'Content-Type': 'application/json'});
    return res.end(JSON.stringify({status:'ok', message:'OpenClaw server running. Place openclaw_dashboard.html in the same folder.'}));
  }
  if (p==='/config')               return handleConfig(res);
  
  // Public routes (login/logout/session)
  if (p==='/auth/login' && req.method==='POST') return handleLogin(body, res);
  if (p==='/auth/logout')                       return handleLogout(res);
  if (p==='/auth/session')                      return handleSessionCheck(req, res);

  // Protected routes check
  const session = getSession(req);
  if (!session && p !== '/' && p !== '/dashboard') {
    return err(res, 'Unauthorized', 401);
  }

  if (p==='/admob/auth-url')       return handleAdMobAuthUrl(res);
  if (p==='/admob/token-exchange'&&req.method==='POST') return handleAdMobTokenExchange(body,res);
  if (p==='/admob/report')         return handleAdMobReport(q,res);
  if (p==='/admob/apps')           return handleAdMobApps(res);
  if (p==='/admob/account')        return handleAdMobAccount(res);
  if (p==='/mintegral/report')     return handleMintegralReport(q,res);
  if (p==='/mintegral/creatives')  return handleMintegralCreatives(q,res);
  if (p==='/perapp/comparison')    return handlePerAppComparison(q,res);
  if (p==='/anthropic/messages' && req.method==='POST') return handleAnthropicProxy(body,res);
  if (p==='/chat/messages'      && req.method==='GET')  return handleGetMessages(q,res);
  if (p==='/chat/send'          && req.method==='POST') return handleChatSend(body,res);
  if (p==='/chat/clear'         && req.method==='POST') return handleChatClear(res);
  res.writeHead(404,{'Content-Type':'application/json'});res.end(JSON.stringify({error:'Not found'}));
});

server.on('error', (e) => {
  if (e.code === 'EADDRINUSE') {
    console.error(`\n❌  Port ${PORT} is already in use.`);
    console.error(`   Run this to find what's using it: netstat -ano | findstr :${PORT}`);
    console.error(`   Or change PORT= in your .env file\n`);
  } else {
    console.error('\n❌  Server error:', e.message);
  }
  process.exit(1);
});

server.listen(PORT,'0.0.0.0',()=>{
  const nets=os.networkInterfaces(), ips=[];
  Object.values(nets).forEach(arr=>arr.forEach(n=>{if(n.family==='IPv4'&&!n.internal)ips.push(n.address);}));
  console.log('\n🦞 OpenClaw Server\n');
  console.log('   Local:   http://localhost:'+PORT+'  (open dashboard here)');
  ips.forEach(ip=>console.log('   Network: http://'+ip+':'+PORT+'  ← share this URL with your team'));
  console.log('');
  console.log('   AdMob:      '+(ADMOB_PUBLISHER_ID?'✓ '+ADMOB_PUBLISHER_ID:'✗ Not configured in .env'));
  console.log('   Mintegral:  '+(MINT_API_KEY?'✓ Configured':'✗ Not configured in .env'));
  console.log('   Claude AI:  '+(ANTHROPIC_API_KEY?'✓ Configured':'✗ Not configured in .env'));
  console.log('   Auth tokens:'+(TOKENS.refreshToken?' ✓ tokens.json found':' ✗ Need OAuth setup — open dashboard → Settings'));
  console.log('');
  console.log('   Bound to port: ' + server.address().port + ' on ' + server.address().address);

  // Self-test: actually connect to confirm the port is reachable
  setTimeout(() => {
    const testReq = http.get(`http://127.0.0.1:${PORT}/`, (res) => {
      console.log('   ✅ Self-test passed — server is reachable on http://127.0.0.1:'+PORT);
      console.log('   Open this URL in your browser now.\n');
    });
    testReq.on('error', (e) => {
      console.error('   ❌ Self-test FAILED — server bound but not reachable:', e.message);
      console.error('   Try running Command Prompt as Administrator and run:');
      console.error('   netsh interface portproxy add v4tov4 listenport='+PORT+' listenaddress=127.0.0.1 connectport='+PORT+' connectaddress=0.0.0.0\n');
    });
    testReq.end();
  }, 500);
});

// GS물류 서버 (단일 파일, Vercel 서버리스, 무의존성)
// 라우팅: vercel.json 의 rewrite 로 /api/* → /api/index 로 들어옴. req.url 로 분기.
import crypto from 'crypto';

const SECRET = process.env.APP_SECRET || 'dev-insecure-secret-change-me';
const KV_URL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || '';
const KV_TOK = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || '';

const mem = new Map();
async function kvGet(key){
  if(!KV_URL){ return mem.has(key)?JSON.parse(mem.get(key)):null; }
  const r = await fetch(`${KV_URL}/get/${encodeURIComponent(key)}`, { headers:{ Authorization:`Bearer ${KV_TOK}` } });
  if(!r.ok) throw new Error('kv get '+r.status);
  const j = await r.json(); if(j.result==null) return null;
  try{ return JSON.parse(j.result); }catch(e){ return null; }
}
async function kvSet(key, val){
  const s = JSON.stringify(val);
  if(!KV_URL){ mem.set(key, s); return; }
  const r = await fetch(`${KV_URL}/set/${encodeURIComponent(key)}`, { method:'POST', headers:{ Authorization:`Bearer ${KV_TOK}`, 'Content-Type':'text/plain' }, body:s });
  if(!r.ok) throw new Error('kv set '+r.status);
}
const getUsers = async()=> (await kvGet('users'))||{};
const setUsers = (u)=> kvSet('users', u);
const getList = async(k)=> (await kvGet(k))||[];
async function pushList(key, item){ const a=(await kvGet(key))||[]; a.push(item); if(a.length>5000)a.splice(0,a.length-5000); await kvSet(key,a); return a; }

function hashPin(phone, pin){ return crypto.createHmac('sha256', SECRET).update('pin|'+phone+'|'+pin).digest('hex'); }
function b64u(buf){ return Buffer.from(buf).toString('base64').replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }
function signToken(payload){
  const h=b64u(JSON.stringify({alg:'HS256',typ:'JWT'}));
  const b=b64u(JSON.stringify({...payload, iat:Date.now(), exp:Date.now()+1000*60*60*24*30}));
  const s=b64u(crypto.createHmac('sha256',SECRET).update(h+'.'+b).digest());
  return h+'.'+b+'.'+s;
}
function verifyToken(tok){
  if(!tok) return null; const p=tok.split('.'); if(p.length!==3) return null;
  const s=b64u(crypto.createHmac('sha256',SECRET).update(p[0]+'.'+p[1]).digest());
  if(s!==p[2]) return null;
  let body; try{ body=JSON.parse(Buffer.from(p[1].replace(/-/g,'+').replace(/_/g,'/'),'base64').toString()); }catch(e){ return null; }
  if(!body.exp||body.exp<Date.now()) return null; return body;
}
function cors(res){ res.setHeader('Access-Control-Allow-Origin','*'); res.setHeader('Access-Control-Allow-Headers','Content-Type,Authorization'); res.setHeader('Access-Control-Allow-Methods','GET,POST,OPTIONS'); }
function send(res, code, obj){ cors(res); res.statusCode=code; res.setHeader('Content-Type','application/json'); res.end(JSON.stringify(obj)); }
async function readBody(req){ if(req.body){ return typeof req.body==='string'?JSON.parse(req.body||'{}'):req.body; } return await new Promise((resolve)=>{ let d=''; req.on('data',c=>d+=c); req.on('end',()=>{ try{ resolve(d?JSON.parse(d):{}); }catch(e){ resolve({}); } }); }); }
function auth(req){ const h=req.headers['authorization']||req.headers['Authorization']||''; const m=/^Bearer\s+(.+)$/.exec(h); return m?verifyToken(m[1]):null; }
function normPhone(p){ return String(p||'').replace(/[^0-9+]/g,''); }
const isEditorRole = (role)=> role==='팀장'||role==='관리자';
function linkKey(a,b){ return [a,b].sort().join('|'); }
function friendState(friends,a,b){ const k=linkKey(a,b); const rel=friends.filter(e=>(e.kind==='accept'||e.kind==='remove')&&linkKey(e.from,e.to)===k).sort((x,y)=>y.ts-x.ts)[0]; return rel?rel.kind:null; }
const areFriends = (friends,a,b)=> friendState(friends,a,b)==='accept';

export default async function handler(req, res){
  if(req.method==='OPTIONS') return send(res,200,{});
  let path='';
  try{ path = new URL(req.url, 'http://x').pathname; }catch(e){ path=req.url||''; }
  path = path.replace(/^\/api/, '').replace(/\/+$/,'') || '/';

  // --- login ---
  if(path==='/login'){
    if(req.method!=='POST') return send(res,405,{error:'POST only'});
    const b=await readBody(req); const phone=normPhone(b.phone); const pin=String(b.pin||''); const name=String(b.name||'').trim();
    if(!phone||!pin) return send(res,400,{error:'전화번호와 PIN이 필요합니다'});
    const users=await getUsers(); let u=users[phone];
    if(!u){ if(!name) return send(res,400,{error:'최초 가입이면 이름이 필요합니다',need:'name'});
      const first=Object.keys(users).length===0;
      u={ phone, name, pinHash:hashPin(phone,pin), role:first?'관리자':'팀원', memo:'', ts:Date.now() };
      users[phone]=u; await setUsers(users);
    } else { if(u.pinHash!==hashPin(phone,pin)) return send(res,401,{error:'PIN이 틀립니다'});
      if(name&&name!==u.name){ u.name=name; users[phone]=u; await setUsers(users); } }
    return send(res,200,{token:signToken({phone:u.phone,role:u.role,name:u.name}), phone:u.phone, name:u.name, role:u.role});
  }

  const me = auth(req);
  if(path!=='/login' && !me && path!=='/') return send(res,401,{error:'로그인이 필요합니다'});

  // --- contacts ---
  if(path==='/contacts'){
    const users=await getUsers();
    if(req.method==='GET'){
      const friends=await getList('friends'); const all=Object.values(users);
      let vis = isEditorRole(me.role) ? all : all.filter(u=>u.phone===me.phone||areFriends(friends,me.phone,u.phone));
      const out=vis.map(u=>({name:u.name,phone:u.phone,memo:u.memo||'',role:u.role})).sort((a,b)=>(a.name||'').localeCompare(b.name||''));
      return send(res,200,{contacts:out, me:{phone:me.phone,name:me.name,role:me.role}, scope:isEditorRole(me.role)?'all':'friends'});
    }
    if(req.method==='POST'){ const b=await readBody(req); const u=users[me.phone]; if(!u) return send(res,404,{error:'사용자 없음'});
      if(typeof b.memo==='string') u.memo=b.memo; if(b.name&&String(b.name).trim()) u.name=String(b.name).trim();
      u.ts=Date.now(); users[me.phone]=u; await setUsers(users); return send(res,200,{ok:true}); }
    return send(res,405,{error:'method'});
  }

  // --- friends ---
  if(path==='/friends'){
    const users=await getUsers();
    const nameOf=(p)=> users[p]?users[p].name:p;
    const resolve=(t)=>{ const p=normPhone(t); if(users[p]) return p; const hit=Object.values(users).find(u=>u.name===String(t).trim()); return hit?hit.phone:null; };
    if(req.method==='GET'){
      const friends=await getList('friends'); const fset={};
      friends.forEach(e=>{ if(e.kind==='accept'){ if(e.from===me.phone)fset[e.to]=1; if(e.to===me.phone)fset[e.from]=1; } });
      const list=Object.keys(fset).filter(p=>areFriends(friends,me.phone,p)).map(p=>({phone:p,name:nameOf(p)}));
      const pending=friends.filter(e=>e.kind==='req'&&e.to===me.phone&&friendState(friends,me.phone,e.from)===null).filter((e,i,a)=>a.findIndex(z=>z.from===e.from)===i).map(e=>({from:e.from,name:nameOf(e.from)}));
      return send(res,200,{friends:list, pending});
    }
    if(req.method==='POST'){ const b=await readBody(req); const action=b.action; const target=resolve(b.target);
      if(!target) return send(res,404,{error:'상대를 찾을 수 없습니다'}); if(target===me.phone) return send(res,400,{error:'본인은 추가할 수 없습니다'});
      const friends=await getList('friends'); const mk=(kind)=>({id:'f'+Date.now().toString(36)+Math.random().toString(36).slice(2,6),kind,from:me.phone,to:target,ts:Date.now()});
      if(action==='req'){ if(areFriends(friends,me.phone,target)) return send(res,200,{ok:true,already:true});
        if(friends.some(e=>e.kind==='req'&&e.from===me.phone&&e.to===target&&friendState(friends,me.phone,target)===null)) return send(res,200,{ok:true,already:true});
        await pushList('friends',mk('req')); return send(res,200,{ok:true}); }
      if(action==='accept'){ if(areFriends(friends,me.phone,target)) return send(res,200,{ok:true}); await pushList('friends',mk('accept')); return send(res,200,{ok:true}); }
      if(action==='remove'){ await pushList('friends',mk('remove')); return send(res,200,{ok:true}); }
      return send(res,400,{error:'action'});
    }
    return send(res,405,{error:'method'});
  }

  // --- notices ---
  if(path==='/notices'){
    if(req.method==='GET'){ const n=await getList('notices'); return send(res,200,{notices:n.slice(-100).sort((a,b)=>b.ts-a.ts)}); }
    if(req.method==='POST'){ if(!isEditorRole(me.role)) return send(res,403,{error:'관리자·팀장만 공지를 보낼 수 있습니다'});
      const b=await readBody(req); const text=String(b.text||'').trim(); if(!text) return send(res,400,{error:'내용이 필요합니다'});
      await pushList('notices',{id:'n'+Date.now().toString(36)+Math.random().toString(36).slice(2,5),from:me.name,fromPhone:me.phone,text,ts:Date.now()}); return send(res,200,{ok:true}); }
    return send(res,405,{error:'method'});
  }

  // --- role (관리자만) ---
  if(path==='/role'){
    if(req.method!=='POST') return send(res,405,{error:'POST only'});
    if(me.role!=='관리자') return send(res,403,{error:'관리자만 역할을 바꿀 수 있습니다'});
    const b=await readBody(req); const tp=normPhone(b.targetPhone); const role=String(b.role||'');
    if(!['팀원','팀장','관리자'].includes(role)) return send(res,400,{error:'role'});
    const users=await getUsers(); if(!users[tp]) return send(res,404,{error:'대상 없음'});
    users[tp].role=role; await setUsers(users); return send(res,200,{ok:true});
  }

  if(path==='/' || path==='/health'){ return send(res,200,{ok:true, service:'gsdock-server', storage: KV_URL?'kv':'memory'}); }
  return send(res,404,{error:'not found', path});
}

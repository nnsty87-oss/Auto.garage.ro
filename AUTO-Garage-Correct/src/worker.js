const COOKIE = "ag_session";
const encoder = new TextEncoder();
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {
  status, headers: { "content-type":"application/json; charset=utf-8", "cache-control":"no-store", ...headers }
});
const fail = (message, status=400) => json({error:message}, status);
const cookieValue = (req, name) => {
  const part = (req.headers.get("Cookie") || "").split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="));
  return part ? decodeURIComponent(part.slice(name.length+1)) : "";
};
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
const unb64 = value => Uint8Array.from(atob(value.replaceAll("-","+").replaceAll("_","/")), c=>c.charCodeAt(0));
async function hmac(secret, value) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign","verify"]);
  return b64(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
}
async function hashPassword(password, salt=b64(crypto.getRandomValues(new Uint8Array(16)))) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2",salt:unb64(salt),iterations:210000,hash:"SHA-256"},key,256);
  return `${salt}.${b64(bits)}`;
}
async function verifyPassword(password, stored) {
  const [salt, expected] = String(stored).split(".");
  if (!salt || !expected) return false;
  const actual = (await hashPassword(password,salt)).split(".")[1];
  return actual === expected;
}
async function sessionUser(req, env) {
  const raw = cookieValue(req, COOKIE);
  if (!raw || !env.SESSION_SECRET) return null;
  const [payload, sig] = raw.split(".");
  if (!payload || !sig || await hmac(env.SESSION_SECRET,payload) !== sig) return null;
  try {
    const data = JSON.parse(new TextDecoder().decode(unb64(payload)));
    if (data.exp < Date.now()) return null;
    return await env.DB.prepare("SELECT id,name,email,role,active FROM users WHERE id=? AND active=1").bind(data.id).first();
  } catch { return null; }
}
const cookie = (value, maxAge=28800) => `${COOKIE}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
async function log(env, userId, action, details="") {
  await env.DB.prepare("INSERT INTO activity_logs(user_id,action,details) VALUES(?,?,?)").bind(userId||null,action,details).run();
}
const resources = {
 customers:{table:"customers",fields:["name","phone","email","notes"],required:["name"],roles:["Fondator","Admin","Membru"]},
 vehicles:{table:"vehicles",fields:["customer_id","brand","model","year","plate","vin","engine","mileage"],required:["customer_id","brand","model"],roles:["Fondator","Admin","Membru"]},
 repairs:{table:"repairs",fields:["vehicle_id","title","description","status","cost","assigned_to"],required:["vehicle_id","title"],roles:["Fondator","Admin","Membru"]},
 appointments:{table:"appointments",fields:["customer_id","vehicle_id","scheduled_at","reason","status"],required:["customer_id","scheduled_at"],roles:["Fondator","Admin"]},
 parts:{table:"parts",fields:["name","code","quantity","unit_price","min_quantity"],required:["name"],roles:["Fondator","Admin"]},
 invoices:{table:"invoices",fields:["customer_id","repair_id","number","amount","status"],required:["customer_id","number","amount"],roles:["Fondator","Admin"]}
};
async function handleApi(req, env) {
  const url = new URL(req.url), path = url.pathname.replace(/^\/api/,"");
  const method = req.method;
  let user = null;
  if (!["/health","/setup","/login"].includes(path)) {
    user = await sessionUser(req,env);
    if (!user) return fail("Sesiunea a expirat. Autentifică-te din nou.",401);
  }
  if (method==="GET" && path==="/health") {
    const row=await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first();
    return json({ok:true,app:"AUTO Garage",hasFounder:(row?.n||0)>0});
  }
  if (method==="POST" && path==="/setup") {
    const body = await req.json().catch(()=>({}));
    if (!env.SETUP_KEY || body.setupKey !== env.SETUP_KEY) return fail("Cheie de configurare incorectă.",403);
    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first();
    if (count.n) return fail("Contul Fondator există deja. Folosește autentificarea.",409);
    const name=String(body.name||"").trim(), email=String(body.email||"").trim().toLowerCase(), password=String(body.password||"");
    if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length<10) return fail("Completează numele, un email valid și o parolă de minimum 10 caractere.");
    const hash=await hashPassword(password);
    await env.DB.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'Fondator')").bind(name,email,hash).run();
    return json({ok:true,message:"Contul Fondator a fost creat. Te poți autentifica."});
  }
  if (method==="POST" && path==="/login") {
    const body=await req.json().catch(()=>({}));
    const email=String(body.email||"").trim().toLowerCase(), password=String(body.password||"");
    const u=await env.DB.prepare("SELECT * FROM users WHERE email=? AND active=1").bind(email).first();
    if (!u || !(await verifyPassword(password,u.password_hash))) return fail("Email sau parolă incorectă.",401);
    const payload=b64(encoder.encode(JSON.stringify({id:u.id,exp:Date.now()+8*60*60*1000})));
    const value=`${payload}.${await hmac(env.SESSION_SECRET,payload)}`;
    await log(env,u.id,"Autentificare");
    return json({user:{id:u.id,name:u.name,email:u.email,role:u.role}},200,{ "set-cookie":cookie(value) });
  }
  if (method==="POST" && path==="/logout") {
    await log(env,user.id,"Deconectare");
    return json({ok:true},200,{"set-cookie":cookie("",0)});
  }
  if (method==="GET" && path==="/me") return json({user});
  if (method==="GET" && path==="/dashboard") {
    const count=async(sql)=>((await env.DB.prepare(sql).first())||{}).n||0;
    const recent=await env.DB.prepare("SELECT l.id,l.action,l.details,l.created_at,u.name user_name FROM activity_logs l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 8").all();
    return json({customers:await count("SELECT COUNT(*) n FROM customers"),vehicles:await count("SELECT COUNT(*) n FROM vehicles"),openRepairs:await count("SELECT COUNT(*) n FROM repairs WHERE status NOT IN ('Finalizată','Anulată')"),appointments:await count("SELECT COUNT(*) n FROM appointments WHERE status='Programată'"),lowStock:await count("SELECT COUNT(*) n FROM parts WHERE quantity<=min_quantity"),recent:recent.results});
  }
  if (path==="/users" && method==="GET") {
    if (!["Fondator","Admin"].includes(user.role)) return fail("Nu ai permisiunea necesară.",403);
    const rows=await env.DB.prepare("SELECT id,name,email,role,active,created_at FROM users ORDER BY id").all(); return json(rows.results);
  }
  if (path==="/users" && method==="POST") {
    if (user.role!=="Fondator") return fail("Doar Fondatorul poate crea utilizatori.",403);
    const b=await req.json().catch(()=>({}));
    if (!b.name||!b.email||String(b.password||"").length<10||!["Admin","Membru"].includes(b.role)) return fail("Completează numele, emailul, parola (minimum 10 caractere) și rolul.");
    try {
      const result=await env.DB.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)").bind(String(b.name).trim(),String(b.email).trim().toLowerCase(),await hashPassword(String(b.password)),b.role).run();
      await log(env,user.id,"Creare utilizator",String(b.email)); return json({ok:true,id:result.meta.last_row_id});
    } catch { return fail("Emailul există deja sau datele nu sunt valide."); }
  }
  if (path==="/logs" && method==="GET") {
    if (!["Fondator","Admin"].includes(user.role)) return fail("Nu ai permisiunea necesară.",403);
    const rows=await env.DB.prepare("SELECT l.*,u.name user_name FROM activity_logs l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 200").all(); return json(rows.results);
  }
  const match=path.match(/^\/(customers|vehicles|repairs|appointments|parts|invoices)$/);
  if (match) {
    const key=match[1], cfg=resources[key];
    if (method==="GET") {
      let sql=`SELECT * FROM ${cfg.table} ORDER BY id DESC LIMIT 500`;
      if(key==="vehicles") sql="SELECT v.*,c.name customer_name FROM vehicles v JOIN customers c ON c.id=v.customer_id ORDER BY v.id DESC LIMIT 500";
      if(key==="repairs") sql="SELECT r.*,v.brand,v.model,v.plate,u.name assigned_name FROM repairs r JOIN vehicles v ON v.id=r.vehicle_id LEFT JOIN users u ON u.id=r.assigned_to ORDER BY r.id DESC LIMIT 500";
      if(key==="appointments") sql="SELECT a.*,c.name customer_name,v.brand,v.model FROM appointments a JOIN customers c ON c.id=a.customer_id LEFT JOIN vehicles v ON v.id=a.vehicle_id ORDER BY a.id DESC LIMIT 500";
      const rows=await env.DB.prepare(sql).all(); return json(rows.results);
    }
    if (method==="POST") {
      if(!cfg.roles.includes(user.role)) return fail("Acces interzis.",403);
      const b=await req.json().catch(()=>({}));
      for(const f of cfg.required) if(b[f]===undefined||String(b[f]).trim()==="") return fail(`Câmp obligatoriu: ${f}`);
      const fields=cfg.fields.filter(f=>b[f]!==undefined);
      if(!fields.length) return fail("Nu există date de salvat.");
      const vals=fields.map(f=>b[f]===""?null:b[f]);
      try {
        const sql=`INSERT INTO ${cfg.table} (${fields.join(",")}) VALUES (${fields.map(()=>"?").join(",")})`;
        const result=await env.DB.prepare(sql).bind(...vals).run();
        await log(env,user.id,`Adăugare ${key}`,`ID ${result.meta.last_row_id}`);
        return json({ok:true,id:result.meta.last_row_id});
      } catch { return fail("Date invalide sau referință inexistentă. Verifică ID-urile asociate."); }
    }
  }
  const repair=path.match(/^\/repairs\/(\d+)\/status$/);
  if(repair && method==="PATCH") {
    const b=await req.json().catch(()=>({})), allowed=["În așteptare","În lucru","Finalizată","Anulată"];
    if(!allowed.includes(b.status)) return fail("Status invalid.");
    await env.DB.prepare("UPDATE repairs SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(b.status,repair[1]).run();
    await log(env,user.id,"Actualizare reparație",`ID ${repair[1]}: ${b.status}`); return json({ok:true});
  }
  if(path==="/users/active" && method==="PATCH") return fail("Funcție indisponibilă în această versiune.");
  return fail("Rută API inexistentă.",404);
}
export default {
  async fetch(req,env) {
    const url=new URL(req.url);
    if(url.pathname.startsWith("/api/")) {
      try { return await handleApi(req,env); }
      catch(e) { console.error(e); return fail("Eroare internă. Verifică baza de date și configurarea Worker-ului.",500); }
    }
    return env.ASSETS.fetch(req);
  }
};
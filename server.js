const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const PORT = process.env.PORT || 3000;
const CACHE_FILE = path.join('/tmp', 'feodo-cache.json');
const CACHE_TTL = 5 * 60 * 1000;
let cache = null;
try { cache = JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8')); } catch {}

function fetchText(url) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, {headers:{'User-Agent':'GlobalThreatMap/1.0 OSINT dashboard'}}, res => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) return fetchText(res.headers.location).then(resolve,reject);
      if (res.statusCode !== 200) return reject(new Error(`HTTP ${res.statusCode}`));
      let data=''; res.setEncoding('utf8'); res.on('data', c => data += c); res.on('end', () => resolve(data));
    });
    req.setTimeout(15000, () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}
function csvParse(text) {
  const lines = text.split(/\r?\n/).filter(x => x && !x.startsWith('#'));
  if (!lines.length) return [];
  const header = lines[0].split(',').map(x=>x.trim());
  return lines.slice(1).map(line => {
    const vals=[]; let cur='', q=false;
    for (let i=0;i<line.length;i++){const c=line[i]; if(c==='"'){q=!q; continue;} if(c===','&&!q){vals.push(cur);cur='';} else cur+=c;} vals.push(cur);
    const o={}; header.forEach((h,i)=>o[h]=vals[i]||''); return o;
  });
}
async function getIntel() {
  const url='https://feodotracker.abuse.ch/downloads/ipblocklist.csv';
  try {
    const csv=await fetchText(url);
    const rows=csvParse(csv);
    const ips=[...new Set(rows.map(r=>r.ip_address).filter(Boolean))].slice(0,120);
    cache={timestamp:Date.now(), ips}; try{fs.writeFileSync(CACHE_FILE,JSON.stringify(cache));}catch{}
    return {status:'LIVE', fetchedAt:new Date().toISOString(), source:'Feodo Tracker (abuse.ch)', ips};
  } catch(e) {
    if(cache?.ips?.length) return {status:'CACHED', fetchedAt:new Date(cache.timestamp).toISOString(), source:'Feodo Tracker (abuse.ch)', ips:cache.ips, error:e.message};
    return {status:'UNAVAILABLE', fetchedAt:null, source:'Feodo Tracker (abuse.ch)', ips:[], error:e.message};
  }
}
function serveStatic(req,res){
  const url=new URL(req.url,'http://localhost'); let p=url.pathname==='/'?'/index.html':url.pathname;
  if(p.includes('..')) return res.writeHead(400).end();
  const file=path.join(__dirname,'public',p);
  fs.readFile(file,(err,data)=>{if(err)return res.writeHead(404).end('Not found'); const ext=path.extname(file); const ct={'.html':'text/html; charset=utf-8','.js':'application/javascript; charset=utf-8','.css':'text/css; charset=utf-8'}[ext]||'application/octet-stream'; res.writeHead(200,{'Content-Type':ct,'Cache-Control':'no-cache'});res.end(data);});
}
const server=http.createServer(async(req,res)=>{
  if(req.url==='/health'){res.writeHead(200,{'Content-Type':'application/json'});return res.end(JSON.stringify({ok:true}));}
  if(req.url.startsWith('/api/intel')){const data=await getIntel();res.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store','Access-Control-Allow-Origin':'*'});return res.end(JSON.stringify(data));}
  serveStatic(req,res);
});
server.listen(PORT,()=>console.log(`Global Threat Map listening on ${PORT}`));

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { execMeshCommand, listEnrichedMeshNodes } from './mesh.mjs';
import { resolveNodeAccess } from './mesh-access.mjs';

const execute = promisify(execFile);
export const PROBE_TIMEOUT_MS = 25000;
export const MAX_AGE_SECONDS = 300;
export const TOOLS = Object.freeze(['node','git','python3','ffmpeg','ffprobe','blender','ollama','docker']);

// Fixed allowlist: no user command, paths, process lists, environment dump, tokens,
// package scans, installation or service start. Raw stderr/output is not returned.
export const PROBE_SCRIPT = String.raw`export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:$HOME/.local/bin:$PATH"
export LC_ALL=C
emit() { printf '%s=%s\n' "$1" "$2"; }
emit mesh_probe 1
os=$(uname -s)
emit os "$os"
emit arch "$(uname -m)"
emit os_release "$(uname -r)"
emit cores "$(getconf _NPROCESSORS_ONLN 2>/dev/null)"
emit disk_kib "$(df -Pk "$HOME" 2>/dev/null | awk 'NR==2 {print $4}')"
case "$os" in
Darwin)
  emit ram_total_bytes "$(sysctl -n hw.memsize 2>/dev/null)"
  emit ram_available_bytes "$(vm_stat 2>/dev/null | awk 'NR==1 {for(i=1;i<=NF;i++) if($i=="of") p=$(i+1)} /Pages free:|Pages speculative:/ {gsub(/[^0-9]/,"",$NF); s+=$NF} END {if(p>0) printf "%.0f",s*p}')"
  emit ram_basis darwin-free-plus-speculative
  emit load1 "$(sysctl -n vm.loadavg 2>/dev/null | awk '{print $2}')"
  if ioreg -r -c IOAccelerator -d 1 2>/dev/null | grep -q IOAccelerator; then emit gpu_feature ioaccelerator; else emit gpu_feature unknown; fi
  ;;
Linux)
  emit ram_total_bytes "$(awk '/^MemTotal:/ {printf "%.0f",$2*1024}' /proc/meminfo 2>/dev/null)"
  emit ram_available_bytes "$(awk '/^MemAvailable:/ {printf "%.0f",$2*1024}' /proc/meminfo 2>/dev/null)"
  emit ram_basis linux-memavailable
  emit load1 "$(awk '{print $1}' /proc/loadavg 2>/dev/null)"
  if test -c /dev/nvidia0; then emit gpu_feature nvidia-device; elif test -c /dev/dri/renderD128; then emit gpu_feature dri-render-device; else emit gpu_feature unknown; fi
  ;;
*) emit gpu_feature unknown ;;
esac
for tool in node git python3 ffmpeg ffprobe blender ollama docker; do
  if command -v "$tool" >/dev/null 2>&1; then
    emit "present_$tool" yes
    case "$tool" in ffmpeg|ffprobe) version=$("$tool" -version 2>/dev/null | head -n 1);; ollama) version=$("$tool" --version 2>/dev/null | awk '/^ollama version is [0-9]|^client version is [0-9]/ {print; exit}');; *) version=$("$tool" --version 2>/dev/null | head -n 1);; esac
    emit "version_$tool" "$version"
  else emit "present_$tool" no
  fi
done
if command -v curl >/dev/null 2>&1; then
  http_code=$(curl --noproxy '*' --max-time 2 --silent --output /dev/null --write-out '%{http_code}' http://127.0.0.1:11434/api/version 2>/dev/null)
  if test "$http_code" = 200; then emit service_ollama reachable; else emit service_ollama unavailable; fi
else emit service_ollama untested
fi
emit mesh_probe_end 1`;

function number(value, factor = 1) {
  if (typeof value !== 'string' || !/^\d+(?:\.\d+)?$/.test(value)) return null;
  const n = Number(value)*factor;
  return Number.isFinite(n) && n >= 0 && n <= Number.MAX_SAFE_INTEGER ? n : null;
}
const safeVersion = value => typeof value === 'string' && /^[A-Za-z0-9 ._,()+:~/-]{1,160}$/.test(value) ? value : null;
export function parseCapabilityProbe(stdout) {
  if (typeof stdout !== 'string' || stdout.length > 32768) throw new Error('Invalid probe output');
  const raw = Object.create(null);
  const allowed = new Set(['mesh_probe','mesh_probe_end','os','arch','os_release','cores','disk_kib','ram_total_bytes','ram_available_bytes','ram_basis','load1','gpu_feature','service_ollama',...TOOLS.flatMap(t=>['present_'+t,'version_'+t])]);
  for (const line of stdout.split(/\r?\n/)) {
    const at = line.indexOf('=');
    const key = line.slice(0,at);
    if (at > 0 && allowed.has(key)) {
      if (Object.hasOwn(raw,key)) throw new Error('Duplicate probe field');
      raw[key] = line.slice(at+1).trim();
    }
  }
  if(raw.mesh_probe !== '1' || raw.mesh_probe_end !== '1' || !/^(Darwin|Linux|FreeBSD)$/.test(raw.os) || !/^[A-Za-z0-9_-]{1,32}$/.test(raw.arch)) throw new Error('Incomplete capability probe');
  const tools = Object.fromEntries(TOOLS.map(t=>[t,{present:raw['present_'+t]==='yes'?true:raw['present_'+t]==='no'?false:null,version: /\d+\.\d+/.test(raw['version_'+t]??'') && !/^warning:/i.test(raw['version_'+t]??'') ? safeVersion(raw['version_'+t]) : null}]));
  const total=number(raw.ram_total_bytes), available=number(raw.ram_available_bytes);
  return {os:raw.os,arch:raw.arch,release:safeVersion(raw.os_release),cores:number(raw.cores),ramTotalBytes:total,ramAvailableBytes:total!==null && available!==null && available<=total?available:null,ramBasis:['darwin-free-plus-speculative','linux-memavailable'].includes(raw.ram_basis)?raw.ram_basis:null,diskAvailableBytes:number(raw.disk_kib,1024),diskBasis:'login-home-volume',load1:number(raw.load1),gpuFeature:['ioaccelerator','nvidia-device','dri-render-device'].includes(raw.gpu_feature)?raw.gpu_feature:null,tools,services:{ollama:['reachable','unavailable'].includes(raw.service_ollama)?raw.service_ollama:'untested'}};
}
const errorReason = error => /timed out|timeout/i.test(String(error)) ? 'probe-timeout' : 'probe-failed';
export async function collectCapabilities({vaultRoot, nodes, readLocal, readRemote, now=()=>Date.now()}={}) {
  const roster=nodes ?? listEnrichedMeshNodes(vaultRoot);
  const local=readLocal ?? (async()=> (await execute('/bin/sh',['-c',PROBE_SCRIPT],{timeout:PROBE_TIMEOUT_MS,maxBuffer:32768})).stdout);
  const remote=readRemote ?? (async node=>{const r=await execMeshCommand(node.ip,"/bin/sh -c '"+PROBE_SCRIPT.replaceAll("'", "'\\''")+"'",{vaultRoot,timeoutMs:PROBE_TIMEOUT_MS});if(!r.success)throw Error('probe-failed');return r.stdout;});
  const rows=await Promise.all(roster.map(async node=>{
    const base={hostname:node.hostname,title:node.title??node.hostname,ip:node.ip??null,self:Boolean(node.self),networkState:node.vault_only?'unobserved':node.online?'online':'offline',recordedHeartbeat:node.last_heartbeat??null,accessConfigured:node.self?null:resolveNodeAccess(node).complete,observedAt:null,probeState:'not-probed',reason:null,resources:null};
    if(!node.self && (!base.accessConfigured || !node.ip)) return {...base,reason:'no-recorded-access'};
    if(!node.self && base.networkState!=='online') return {...base,reason:'network-not-online'};
    try {
      const output=await (node.self?local(node):remote(node));
      const resources=parseCapabilityProbe(output);
      const at=now();
      return {...base,observedAt:new Date(at).toISOString(),expiresAt:new Date(at+MAX_AGE_SECONDS*1000).toISOString(),probeState:'verified',resources};
    } catch(error){ return {...base,probeState:'failed',reason:errorReason(error.message),attemptedAt:new Date(now()).toISOString()}; }
  }));
  return {ok:true,observedAt:new Date(now()).toISOString(),maxAgeSeconds:MAX_AGE_SECONDS,nodes:rows,scope:'single-node observations; no shared memory pool or admission'};
}

export function validateConstraints(input) {
  if(!input || typeof input!=='object' || Array.isArray(input)) throw Error('Constraints must be an object');
  const allowed=['tools','services','arch','os','minCores','minRamGiB','minDiskGiB','maxLoadPerCore','gpuFeature','selfOnly','maxAgeSeconds'];
  if(Object.keys(input).some(k=>!allowed.includes(k)))throw Error('Unknown placement constraint');
  if(input.tools!==undefined && (!Array.isArray(input.tools)||input.tools.some(t=>!TOOLS.includes(t))||new Set(input.tools).size!==input.tools.length))throw Error('tools must be unique allowlisted runtime names');
  if(input.services!==undefined&&(!Array.isArray(input.services)||input.services.some(x=>x!=='ollama')||new Set(input.services).size!==input.services.length))throw Error('services must be unique allowlisted service names');
  for(const key of ['arch','os']) if(input[key]!==undefined && (typeof input[key]!=='string'||!/^[-A-Za-z0-9_]{1,32}$/.test(input[key])))throw Error('Invalid '+key);
  for(const key of ['minCores','minRamGiB','minDiskGiB','maxLoadPerCore','maxAgeSeconds']) if(input[key]!==undefined && (typeof input[key]!=='number'||!Number.isFinite(input[key])||input[key]<0||input[key]>1e6))throw Error('Invalid '+key);
  if(input.maxAgeSeconds!==undefined && (input.maxAgeSeconds<=0||input.maxAgeSeconds>MAX_AGE_SECONDS))throw Error('maxAgeSeconds must be within observation lifetime');
  if(input.minCores!==undefined&&!Number.isInteger(input.minCores))throw Error('minCores must be an integer');
  if(input.selfOnly!==undefined&&typeof input.selfOnly!=='boolean')throw Error('Invalid selfOnly');
  if(input.gpuFeature!==undefined&&!['ioaccelerator','nvidia-device','dri-render-device'].includes(input.gpuFeature))throw Error('Invalid gpuFeature');
  return { ...input, tools:input.tools??[],services:input.services??[],maxAgeSeconds:input.maxAgeSeconds??MAX_AGE_SECONDS };
}

export function recommendPlacement(snapshot,input, now=Date.now()) {
  const task=validateConstraints(input);
  const candidates=snapshot.nodes.map(node=>{
    const r=node.resources, reasons=[];
    const age=(now-Date.parse(node.observedAt))/1000;
    if(node.probeState!=='verified'||!r) reasons.push(node.reason||'execution-unverified');
    if(!Number.isFinite(age)||age<0||age>task.maxAgeSeconds||!Number.isFinite(Date.parse(node.expiresAt))||now>Date.parse(node.expiresAt))reasons.push('observation-stale-or-unknown');
    if(task.selfOnly&&!node.self)reasons.push('local-node-required');
    if(r){
      if(task.arch&&r.arch!==task.arch)reasons.push('architecture-mismatch');
      if(task.os&&r.os!==task.os)reasons.push('os-mismatch');
      for(const tool of task.tools)if(!r.tools?.[tool]?.present||!r.tools[tool].version)reasons.push('runtime-unverified:'+tool);
      for(const service of task.services)if(r.services?.[service]!=='reachable')reasons.push('service-unverified:'+service);
      for(const [key,field,factor] of [['minCores','cores',1],['minRamGiB','ramAvailableBytes',2**30],['minDiskGiB','diskAvailableBytes',2**30]])if(task[key]!==undefined&&(!Number.isFinite(r[field])||r[field]<task[key]*factor))reasons.push('insufficient-or-unknown:'+field);
      if(task.gpuFeature&&r.gpuFeature!==task.gpuFeature)reasons.push('gpu-feature-unverified');
      if(task.maxLoadPerCore!==undefined&&(!Number.isFinite(r.load1)||!r.cores||r.load1/r.cores>task.maxLoadPerCore))reasons.push('load-too-high-or-unknown');
    }
    return {hostname:node.hostname,title:node.title??node.hostname,ip:node.ip,self:node.self,eligible:reasons.length===0,reasons,resources:r,observedAt:node.observedAt,expiresAt:node.expiresAt};
  });
  const ranked=candidates.filter(c=>c.eligible).sort((a,b)=>{
    const load=x=>Number.isFinite(x.resources.load1)&&x.resources.cores>0?x.resources.load1/x.resources.cores:Infinity;
    return (load(a)-load(b)||0)||(b.resources.ramAvailableBytes??-1)-(a.resources.ramAvailableBytes??-1)||(b.resources.diskAvailableBytes??-1)-(a.resources.diskAvailableBytes??-1)||Number(b.self)-Number(a.self)||String(a.hostname).localeCompare(String(b.hostname),'en');
  });
  return {ok:true,observedAt:new Date(now).toISOString(),constraints:task,recommended:ranked[0]?.hostname??null,ranked:ranked.map(x=>x.hostname),candidates,selectionPolicy:'lowest known load per core, then available RAM, disk, local preference and hostname',admitted:false,dispatch:false,admissionOwner:'project-manager compute'};
}

"""审核后显式刷新/验证白名单摘要，生成不含依赖、配置与凭据的确定性发行包。"""
from __future__ import annotations
import argparse,gzip,hashlib,io,json,os,re,tarfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
MCP_CORE=['package.json','package-lock.json','server.mjs','gateway.mjs','credentials.mjs','setup.mjs','setup-http.py','AGENTS.knowledge.md','skills/ragflow-search/SKILL.md','skills/weknora-search/SKILL.md','http-server.mjs','install-http.sh']
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def files():
    raw=json.loads((ROOT/'release-files.json').read_text())
    if set(raw)!={'files'} or not isinstance(raw['files'],list) or len(raw['files'])!=len(set(raw['files'])):raise ValueError('invalid source whitelist')
    names=raw['files']+['release-files.json']
    for name in names:
        p=ROOT/name
        if not re.fullmatch(r'[A-Za-z0-9_./-]+',name) or Path(name).is_absolute() or '..' in Path(name).parts or set(Path(name).parts)&{'.git','.venv','node_modules','.recovery','tmp'} or name.endswith(('.enc','.cred','.env')) or 'settings.local' in name:raise ValueError('unsafe source name')
        if not p.is_file() or p.is_symlink() or p.resolve()!=p.absolute() or p.stat().st_size>10*1024*1024:raise ValueError('unsafe/missing source file')
    return sorted(names)
def lines(names,base):return ''.join(sha(base/n)+'  '+n+'\n' for n in sorted(names))
def write_manifest(p,text):
    if p.is_symlink():raise ValueError('manifest symlink')
    p.write_text(text)
def refresh():
    names=files()
    gateway=[str(Path(n).relative_to('gateway')) for n in names if n.startswith('gateway/') and n!='gateway/SHA256SUMS']
    write_manifest(ROOT/'gateway/SHA256SUMS',lines(gateway,ROOT/'gateway'))
    write_manifest(ROOT/'mcp/SHA256SUMS',lines(MCP_CORE,ROOT/'mcp'))
    write_manifest(ROOT/'SHA256SUMS',lines(names,ROOT))
def verify():
    names=files()
    if (ROOT/'SHA256SUMS').is_symlink() or (ROOT/'SHA256SUMS').read_text()!=lines(names,ROOT):raise ValueError('source manifest mismatch; review changes, do not bypass hashes')
    gateway=[str(Path(n).relative_to('gateway')) for n in names if n.startswith('gateway/') and n!='gateway/SHA256SUMS']
    if (ROOT/'gateway/SHA256SUMS').read_text()!=lines(gateway,ROOT/'gateway') or (ROOT/'mcp/SHA256SUMS').read_text()!=lines(MCP_CORE,ROOT/'mcp'):raise ValueError('component manifest mismatch')
    return names
def pack(path):
    names=verify()+['SHA256SUMS'];sidecar=Path(str(path)+'.sha256')
    if path.exists() or path.is_symlink() or sidecar.exists() or sidecar.is_symlink():raise ValueError('output exists; do not overwrite a published version')
    with path.open('xb') as raw:
        with gzip.GzipFile(filename='',fileobj=raw,mode='wb',mtime=0) as compressed:
            with tarfile.open(fileobj=compressed,mode='w') as archive:
                for name in sorted(names):
                    data=(ROOT/name).read_bytes();info=tarfile.TarInfo('fastapi-rag-3.0.0/'+name);info.size=len(data);info.mode=0o755 if name.endswith('.sh') else 0o644;info.mtime=0
                    archive.addfile(info,io.BytesIO(data))
        raw.flush();os.fsync(raw.fileno())
    with sidecar.open('x') as f:f.write(sha(path)+'  '+path.name+'\n')
    return {'archive':str(path),'sha256':sha(path),'files':len(names)}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['verify','refresh','pack']);p.add_argument('--output',type=Path);a=p.parse_args()
    if a.action=='refresh':refresh();result={'status':'refreshed','files':len(verify())}
    elif a.action=='verify':result={'status':'verified','files':len(verify())}
    else:
        if a.output is None:p.error('pack requires --output')
        result=pack(a.output.expanduser())
    print(json.dumps(result,ensure_ascii=False))
if __name__=='__main__':main()

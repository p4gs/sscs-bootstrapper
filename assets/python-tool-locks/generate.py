#!/usr/bin/env python3
"""Resolve exact official PyPI wheel dependency sets into a review directory.

Uses the already installed pip's vendored packaging implementation only for
PEP markers, requirement specs and wheel tags, not for network or installation.
No package is imported, installed, or given access to this process.
See docs/tool-bootstrap-python.md for invocation and integrity limitations.
"""
import email.parser, hashlib, json, os, re, subprocess, sys, urllib.parse
from functools import cache
from datetime import datetime, timezone
from pip._vendor.packaging import tags
from pip._vendor.packaging.requirements import Requirement
from pip._vendor.packaging.utils import canonicalize_name, parse_wheel_filename
from pip._vendor.packaging.version import Version
from pip._vendor.packaging.specifiers import SpecifierSet
from pip._vendor.packaging.markers import default_environment
from pathlib import Path

ROOT=Path(os.environ['SSCSB_PY_LOCK_SCRATCH']).resolve(strict=True)
OUT=ROOT/'cache3'
OUT.mkdir(exist_ok=True)
SNAPSHOT=os.environ.get('SSCSB_PY_LOCK_SNAPSHOT', '2026-12-05T21:26:00+00:00')
AT=datetime.fromisoformat(SNAPSHOT)
PLATFORM=sys.argv[1]
if PLATFORM=='macos-arm64':
    platform=list(tags.mac_platforms((14,0),'arm64')); plat=('Darwin','darwin','posix','arm64','macOS 14 arm64')
elif PLATFORM=='macos-x86_64':
    platform=list(tags.mac_platforms((14,0),'x86_64')); plat=('Darwin','darwin','posix','x86_64','macOS 14 x86_64')
elif PLATFORM.startswith('linux-'):
    arch=PLATFORM.removeprefix('linux-'); platform=[f'manylinux_2_{v}_{arch}' for v in range(34,16,-1)]+[f'manylinux2014_{arch}']; plat=('Linux','linux','posix',arch,f'glibc >= 2.34 Linux {arch}')
elif PLATFORM.startswith('windows-'):
    arch=PLATFORM.removeprefix('windows-'); platform=[f'win_{arch}']; plat=('Windows','win32','nt',{'amd64':'AMD64','arm64':'ARM64'}[arch],f'Windows {arch}')
else: raise ValueError(PLATFORM)
allowed={x:i for i,x in enumerate(dict.fromkeys(list(tags.cpython_tags((3,12), ['cp312'], platform))+list(tags.compatible_tags((3,12),'cp312',platform))))}
e=default_environment()
e.update(zip(('platform_system','sys_platform','os_name','platform_machine'),plat[:4]))
e.update(python_version='3.12', python_full_version='3.12.0',implementation_version='3.12.0',implementation_name='cpython',platform_python_implementation='CPython',platform_release='',platform_version='')

def fetch(url, limit=15000000, mime=None):
    u=urllib.parse.urlsplit(url)
    if u.scheme!='https' or u.netloc not in ('pypi.org','files.pythonhosted.org') or u.fragment or u.query: raise ValueError(url)
    key=OUT/hashlib.sha256(url.encode()).hexdigest()
    if not key.is_file():
        argv=['curl','-q','--proto','=https','--max-time','24','--max-filesize',str(limit),'-fsS']
        if mime: argv+=['-H','Accept: '+mime]
        body=subprocess.check_output([*argv,'--',url])
        if len(body)>limit: raise ValueError('too large')
        temp=key.with_suffix('.'+str(os.getpid()))
        temp.write_bytes(body);temp.replace(key)
    return key.read_bytes()

@cache
def files(name):
    assert re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*',name), name
    data=json.loads(fetch('https://pypi.org/simple/'+name+'/', mime='application/vnd.pypi.simple.v1+json'))
    assert canonicalize_name(data['name'])==name
    matches={}
    for row in data['files']:
        if not row['filename'].endswith('.whl') or row.get('yanked'): continue
        if 'upload-time' in row and datetime.fromisoformat(row['upload-time'].replace('Z','+00:00'))>AT: continue
        n,v,b,t=parse_wheel_filename(row['filename'])
        if n!=name or v.is_devrelease: continue
        ranks=[allowed[tag] for tag in t if tag in allowed]
        if not ranks or not SpecifierSet(row.get('requires-python') or '').contains('3.12.0'): continue
        if not re.fullmatch(r'[0-9a-f]{64}',row.get('hashes',{}).get('sha256','')): continue
        if not row['url'].startswith('https://files.pythonhosted.org/packages/') or urllib.parse.unquote(urllib.parse.urlsplit(row['url']).path.rsplit('/',1)[-1])!=row['filename']: continue
        rank=min(ranks)
        if not(v in matches) or rank<matches[v][0]: matches[v]=(rank,row)
    return tuple((v,matches[v][1]) for v in sorted(matches,reverse=True))

@cache
def meta(url, expected, filename, wheel_sha):
    if expected:
        body=fetch(url+'.metadata',1000000)
        assert hashlib.sha256(body).hexdigest()==expected, url
    else:
        from zipfile import ZipFile
        from io import BytesIO
        whl=fetch(url,12000000)
        assert hashlib.sha256(whl).hexdigest()==wheel_sha, url
        with ZipFile(BytesIO(whl)) as z:
            names=[n for n in z.namelist() if re.fullmatch(r'[^/]+\.dist-info/METADATA',n)]
            assert len(names)==1
            assert z.getinfo(names[0]).file_size<=1000000
            body=z.read(names[0])
    md=email.parser.BytesParser().parsebytes(body)
    return md,hashlib.sha256(body).hexdigest()

def evidence(row):
    cm=row.get('core-metadata') or row.get('data-dist-info-metadata')
    return meta(row['url'], cm.get('sha256') if isinstance(cm,dict) else None,row['filename'],row['hashes']['sha256'])

def deps(row, extras):
    md,_=evidence(row)
    for value in md.get_all('Requires-Dist',[]):
        r=Requirement(value)
        if r.marker and any(k in str(r.marker) for k in ('platform_release','platform_version')):
            raise ValueError(f'Unspecified platform marker: {value}')
        if r.marker is not None and not any(r.marker.evaluate({**e,'extra':x}) for x in {''}|extras): continue
        if r.url: raise ValueError(f'Direct URL dependency unsupported {value}')
        yield r

def solve(seed):
    def attempt(chosen):
        reqs={}; ex={}; trail=[seed]; seen=set()
        while trail:
            r=trail.pop(); n=canonicalize_name(r.name)
            if str(r) in seen: continue
            seen.add(str(r)); reqs.setdefault(n,set()).add(str(r.specifier))
            ex.setdefault(n,set()).update(canonicalize_name(x) for x in r.extras)
            if n in chosen:
                v,row=chosen[n]
                if not r.specifier.contains(v, prereleases=True): return None
                trail.extend(deps(row,ex[n]))
        missing=[n for n in reqs if n not in chosen]
        if not missing: return chosen,reqs,ex
        def candidate(n,v):
            specs=[SpecifierSet(s) for s in reqs[n]]
            return (not v.is_prerelease or any(s.prereleases for s in specs)) and all(s.contains(v,prereleases=True) for s in specs)
        choices={n:[(v,r) for v,r in files(n) if candidate(n,v)] for n in missing}
        n=min(missing,key=lambda n:(len(choices[n]),-len(reqs[n]),n))
        for v,r in choices[n]:
            md,_=evidence(r)
            if canonicalize_name(md['Name'])!=n or Version(md['Version'])!=v or not SpecifierSet(md['Requires-Python'] or '').contains('3.12.0'): continue
            result=attempt({**chosen,n:(v,r)})
            if result: return result
        return None
    result=attempt({})
    if result is None: raise ValueError(f'No verified compatible wheel closure for {seed}')
    chosen,reqs,ex=result
    rows=[]
    for n,(v,r) in sorted(chosen.items()):
        d,sha=evidence(r)
        active=sorted(set(str(x) for x in deps(r,ex[n])))
        for dep in (Requirement(x) for x in active):
            dname=canonicalize_name(dep.name)
            assert dname in chosen and dep.specifier.contains(chosen[dname][0],prereleases=True)
        rows.append(dict(name=n,version=str(v),filename=r['filename'],sha256=r['hashes']['sha256'],url=r['url'],metadata_sha256=sha,size=r.get('size'),requires_python=d['Requires-Python'],extras=sorted(ex[n]),active_dependencies=active))
    return dict(schema=1,index='https://pypi.org/simple/',distribution_snapshot=SNAPSHOT,tool=seed.name,version=str(chosen[canonicalize_name(seed.name)][0]),target=dict(python='CPython 3.12',python_full_version=e['python_full_version'],platform=plat[-1],wheel_platforms=platform),wheels=rows)

for seed in map(Requirement,sys.argv[2:]):
    result=solve(seed)
    path=ROOT/f'{canonicalize_name(seed.name)}-cp312-{PLATFORM}.json'
    path.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(f'{path}: {len(result["wheels"])} verified wheels',flush=True)

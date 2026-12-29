"""Bounded capture of synthetic public-source Core ML package Manifest.json.
Export digests only by default. Local retention of known manifest bytes is
explicit. Compare UUID normalization separately
from source bytes; no model package is rewritten or stripped of provenance.
"""
import argparse,hashlib,json,re
from pathlib import Path
from package_evidence import digest,need,REGENERATED,files,tree_hash

SCHEMA='synthetic-manifest-observation/3'
# Closed vocabulary: never expose arbitrary parser errors or unknown values.
FAILURE_CODES={'manifest size':'size','duplicate key':'duplicate_json_key','unknown top-level schema':'top_level_schema','unknown format':'format_version','unknown item inventory':'item_inventory','unexpected identifier':'uuid_syntax','duplicate uuid identity':'duplicate_uuid_identity','unknown item or content outside synthetic allowlist':'item_metadata','duplicate semantic item':'duplicate_role','root model binding disagrees':'root_binding'}
def schema_failure(err):
    if isinstance(err,json.JSONDecodeError):return 'invalid_json'
    if isinstance(err,UnicodeDecodeError):return 'invalid_encoding'
    return FAILURE_CODES.get(str(err),'other_schema_failure')
KNOWN={'model.mlmodel':{'author':'com.apple.CoreML','description':'CoreML Model Specification','name':'model.mlmodel','path':'com.apple.CoreML/model.mlmodel'},'weights':{'author':'com.apple.CoreML','description':'CoreML Model Weights','name':'weights','path':'com.apple.CoreML/weights'}}
def sha(b):return hashlib.sha256(b).hexdigest()
def unique(pairs):
    out={}
    for k,v in pairs:
        need(k not in out,'duplicate key');out[k]=v
    return out

def canonical(raw):
    need(0<len(raw)<=65536,'manifest size')
    data=json.loads(raw,object_pairs_hook=unique)
    need(isinstance(data,dict) and set(data)=={'fileFormatVersion','itemInfoEntries','rootModelIdentifier'},'unknown top-level schema')
    need(data['fileFormatVersion']=='1.0.0','unknown format')
    entries=data['itemInfoEntries'];need(isinstance(entries,dict) and len(entries)==2,'unknown item inventory')
    seen={};uuid_identities=set()
    for ident,row in entries.items():
        need(isinstance(ident,str) and re.fullmatch(r'[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}',ident),'unexpected identifier')
        need(ident.lower() not in uuid_identities,'duplicate uuid identity');uuid_identities.add(ident.lower())
        need(isinstance(row,dict) and row.get('name') in KNOWN and row==KNOWN[row['name']],'unknown item or content outside synthetic allowlist')
        need(row['name'] not in seen,'duplicate semantic item');seen[row['name']]=ident
    need(set(seen)==set(KNOWN) and data['rootModelIdentifier']==seen['model.mlmodel'],'root model binding disagrees')
    normalized={'fileFormatVersion':data['fileFormatVersion'],'entries':dict(sorted(KNOWN.items())),'rootModelName':'model.mlmodel'}
    return {'uuid_normalized_sha256':digest(normalized),'parsed_with_uuid_sha256':digest(data),
            'identifiers':seen,'root_id':data['rootModelIdentifier']}

def capture(kit,out,keep_raw=False):
    out.mkdir(mode=0o700);build=(kit/'BUILD.json').read_bytes();b=json.loads(build,object_pairs_hook=unique);e=(kit/'package-evidence.json').read_bytes();need(sha(e)==b['package_evidence_sha256'],'package evidence unbound');records=json.loads(e,object_pairs_hook=unique)['models'];data={}
    for name in sorted(REGENERATED):
        pkg=kit/'artifacts'/name/'model.mlpackage'
        need(pkg.resolve()==pkg.absolute(),'linked package path')
        snapshot=files(pkg)
        need(snapshot==records[name]['files'] and tree_hash(snapshot)==b['packages'][name],'package inventory changed')
        p=pkg/'Manifest.json';need(records[name]['package_sha256']==b['packages'][name],'package digest mismatch');m=records[name]['files']['Manifest.json'];need(p.is_file() and not p.is_symlink() and p.stat().st_size<=65536,'manifest unavailable or too large');raw=p.read_bytes();need(sha(raw)==m['sha256'] and len(raw)==m['bytes'],'manifest differs from package receipt');r={'raw_sha256':sha(raw),'bytes':len(raw),'package_sha256':b['packages'][name]}
        try: normalized=canonical(raw)
        except (ValueError,TypeError,KeyError,UnicodeDecodeError) as err:r.update(status='unrecognized_schema_raw_not_exported',error_type=type(err).__name__,failure_code=schema_failure(err))
        else:
            if keep_raw:
                with (out/(name+'.Manifest.json')).open('xb') as f:f.write(raw)
            r.update(status='validated_synthetic_manifest',raw_retained=keep_raw,
                     parsed_with_uuid_sha256=normalized['parsed_with_uuid_sha256'],
                     uuid_normalized_sha256=normalized['uuid_normalized_sha256'],
                     identifier_sha256={k:sha(v.encode()) for k,v in normalized['identifiers'].items()},
                     identifier_casefold_sha256={k:sha(v.lower().encode()) for k,v in normalized['identifiers'].items()})
        need(files(pkg)==snapshot,'package changed during capture')
        data[name]=r
    need((kit/'BUILD.json').read_bytes()==build and (kit/'package-evidence.json').read_bytes()==e,'receipt changed')
    with (out/'receipt.json').open('x') as h:json.dump({'schema':SCHEMA,'scope':'synthetic public-source build manifest only; no runtime claim','build_sha256':sha(build),'models':data},h,sort_keys=True,indent=2);h.write('\n')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('kit',type=Path);p.add_argument('out',type=Path);p.add_argument('--keep-raw-local',action='store_true');a=p.parse_args();capture(a.kit,a.out,a.keep_raw_local)
if __name__=='__main__':main()

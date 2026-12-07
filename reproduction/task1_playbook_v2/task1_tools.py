"""Task 1 analysis utilities for NF-UNSW-NB15-v2. Raw CSV is never modified."""
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import platform
import time
import numpy as np
import pandas as pd

VERSION = 'task1-3.0'
DATASET = 'nf-unsw-nb15-v2'
SOURCE = 'https://rdm.uq.edu.au/files/8c6e2a00-ef9c-11ed-827d-e762de186848'
TERMS = 'https://espace.library.uq.edu.au/view/UQ:ffbb0c1'
EXPECTED_HASH = '05019e3ac8d55b3f074f9f042623bbbb1af2527b8b78558c69353ccb2ccefa3f'
EXPECTED_ROWS = 2390275
CATEGORIES = {'L4_SRC_PORT','L4_DST_PORT','PROTOCOL','L7_PROTO','ICMP_TYPE',
              'ICMP_IPV4_TYPE','DNS_QUERY_TYPE','FTP_COMMAND_RET_CODE'}
BITMASKS = {'TCP_FLAGS','CLIENT_TCP_FLAGS','SERVER_TCP_FLAGS'}
IDENTIFIERS = {'IPV4_SRC_ADDR','IPV4_DST_ADDR','DNS_QUERY_ID'}
ATTACKS = {'Benign','Analysis','Backdoor','DoS','Exploits','Fuzzers','Generic',
           'Reconnaissance','Shellcode','Worms'}
SELECTED = ['IN_BYTES','OUT_BYTES','IN_PKTS','OUT_PKTS','FLOW_DURATION_MILLISECONDS']

def sha256(path):
    h = hashlib.sha256()
    with open(path,'rb') as stream:
        for block in iter(lambda:stream.read(8*1024*1024),b''):
            h.update(block)
    return h.hexdigest()

def read_chunks(path, chunksize=50000):
    return pd.read_csv(path, dtype='string', keep_default_na=False,
                       on_bad_lines='error', chunksize=chunksize)

def feature_role(name):
    if name == 'Label': return 'target'
    if name == 'Attack': return 'evaluation_label'
    if name in IDENTIFIERS or name.startswith('__') or name == 'Dataset': return 'identifier_or_provenance'
    if name in CATEGORIES: return 'categorical_predictor'
    if name in BITMASKS: return 'bitmask_predictor'
    return 'numeric_predictor'

def numeric_columns(columns):
    return [c for c in columns if feature_role(c) in
            {'numeric_predictor','categorical_predictor','bitmask_predictor'}]

def invalid_numeric(values, name):
    """Only explicit numeric-format and broad domain constraints, never IQR-based rejection."""
    bad = values.notna() & (values < 0)
    if name in {'L4_SRC_PORT','L4_DST_PORT','DNS_QUERY_ID'}:
        bad |= values > 65535
    if name in {'PROTOCOL','MIN_TTL','MAX_TTL','ICMP_IPV4_TYPE'}:
        bad |= values > 255
    if name in BITMASKS:
        bad |= values > 255
    return bad.fillna(False)

def audit_source(csv_path, out, sample_size=100000, chunksize=50000, seed=42, reuse=True):
    """Full-file quality audit + random priority sample; exact duplicate verification if candidates exist."""
    path, out = Path(csv_path).resolve(), Path(out)
    out.mkdir(parents=True,exist_ok=True)
    digest = sha256(path)
    if digest != EXPECTED_HASH:
        raise ValueError('CSV differs from the reviewed Drive dataset hash; review provenance before proceeding.')
    signature = {'helper_version':VERSION,'raw_sha256':digest,'seed':seed,
                 'sample_size_requested':sample_size,'chunksize':chunksize}
    cached = out/'source_audit.json'
    if reuse and cached.exists():
        result = json.loads(cached.read_text())
        required=['development_sample.parquet','full_quality.csv','full_attack_counts.csv',
                  'full_label_counts.csv','source_manifest.csv']
        if all(result.get(k)==v for k,v in signature.items()) and all((out/f).exists() for f in required):
            print('Reused audited sample after source-hash and configuration checks.')
            return pd.read_parquet(out/'development_sample.parquet'),result
    start=time.perf_counter(); rng=np.random.default_rng(seed)
    pool=pd.DataFrame(); labels=Counter(); attacks=Counter(); cross=Counter()
    quality={}; hashes=[]; total=0; columns=None; invalid_labels=0; mismatches=0
    for chunk in read_chunks(path,chunksize):
        if columns is None:
            columns=chunk.columns.tolist()
            if len(columns)!=45 or not {'Label','Attack'}.issubset(columns):
                raise ValueError('Unexpected UQ v2 schema')
            quality={c:Counter() for c in columns}
        if chunk.columns.tolist()!=columns: raise ValueError('Schema changed while reading')
        hashes.append(pd.util.hash_pandas_object(chunk,index=False).to_numpy(dtype='uint64'))
        stripped=chunk.apply(lambda s:s.str.strip())
        labels.update(stripped['Label'].value_counts().to_dict())
        attacks.update(stripped['Attack'].value_counts().to_dict())
        cross.update(pd.MultiIndex.from_frame(stripped[['Attack','Label']]).value_counts().to_dict())
        y=pd.to_numeric(stripped['Label'],errors='coerce')
        invalid_labels+=int((~y.isin([0,1])).sum())
        known=stripped['Attack'].isin(ATTACKS)
        mismatches+=int((known & y.isin([0,1]) & (y != stripped['Attack'].ne('Benign').astype(int))).sum())
        for c in columns:
            s=stripped[c]; blank=s.eq(''); quality[c]['blank']+=int(blank.sum())
            quality[c]['whitespace_changed']+=int(chunk[c].ne(s).sum())
            if c in numeric_columns(columns) or c=='Label':
                v=pd.to_numeric(s.mask(blank),errors='coerce')
                inf=np.isinf(v.to_numpy(dtype=float,na_value=np.nan))
                quality[c]['parse_failure']+=int((~blank & v.isna()).sum())
                quality[c]['infinite']+=int(inf.sum())
                quality[c]['outside_basic_domain']+=int(invalid_numeric(v.mask(inf),c).sum())
        chunk['__file_sha256']=digest
        chunk['__row_offset']=np.arange(total,total+len(chunk))
        chunk['__priority']=rng.random(len(chunk)); total+=len(chunk)
        pool=pd.concat([pool,chunk],ignore_index=True).nsmallest(sample_size,'__priority')
    if total != EXPECTED_ROWS: raise ValueError('Unexpected observed row count')
    allhash=np.concatenate(hashes); unique,counts=np.unique(allhash,return_counts=True)
    candidate_hash=unique[counts>1]
    candidate_count=int(counts[counts>1].sum())
    duplicate_extra=0; duplicate_members=0
    if candidate_count:
        if candidate_count>500000: raise ValueError('Too many duplicate candidates for bounded exact verification')
        candidates=[]
        for chunk in read_chunks(path,chunksize):
            h=pd.util.hash_pandas_object(chunk,index=False).to_numpy(dtype='uint64')
            candidates.append(chunk.loc[np.isin(h,candidate_hash)])
        same=pd.concat(candidates,ignore_index=True)
        duplicate_extra=int(same.duplicated(keep='first').sum())
        duplicate_members=int(same.duplicated(keep=False).sum())
    sample=pool.drop(columns='__priority').reset_index(drop=True)
    sample.to_parquet(out/'development_sample.parquet',index=False)
    pd.DataFrame([{'column':c,**quality[c]} for c in columns]).fillna(0).to_csv(out/'full_quality.csv',index=False)
    pd.Series(labels,name='count').rename_axis('Label').to_csv(out/'full_label_counts.csv')
    pd.Series(attacks,name='count').rename_axis('Attack').to_csv(out/'full_attack_counts.csv')
    pd.DataFrame([{'Attack':a,'Label':l,'count':n} for (a,l),n in cross.items()]).to_csv(out/'full_label_crosscheck.csv',index=False)
    result={**signature,'observed_rows':total,'original_columns':len(columns),
            'sample_rows':len(sample),'invalid_labels':invalid_labels,'label_attack_mismatches':mismatches,
            'duplicate_candidate_rows':candidate_count,'exact_duplicate_extra_rows':duplicate_extra,
            'exact_duplicate_group_members':duplicate_members,'seconds':time.perf_counter()-start,
            'scan_scope':'entire supplied NF-UNSW-NB15-v2 CSV; not event-level uniqueness certification',
            'execution_platform':platform.platform(),'python':platform.python_version(),
            'pandas':pd.__version__,'numpy':np.__version__,
            'audited_at_utc':datetime.now(timezone.utc).isoformat()}
    (out/'source_audit.json').write_text(json.dumps(result,indent=2))
    manifest=dict(dataset_id=DATASET,capture_origin='UNSW-NB15',parent_capture_id='UNSW-NB15',
        representation_version='NetFlow-v2',source_url=SOURCE,publisher='University of Queensland',
        license_url=TERMS,license_status='publisher terms page requires manual review; no redistribution rights assumed',
        downloaded_at='exact original download time not recorded; Drive upload observed 2026-11-16T18:09:04Z',
        raw_sha256=digest,partition_path='data/raw/uq/data/NF-UNSW-NB15-v2.csv',
        physical_rows=total,schema_hash=hashlib.sha256(json.dumps(columns).encode()).hexdigest(),
        label_mapping_version='uq-v2-binary-0-benign-1-attack',observation_unit='NetFlow record',
        duplicate_policy='verify exact raw payload repetitions; do not equate feature equality with event identity',
        accepted_rows=total-invalid_labels,rejected_rows=invalid_labels,
        notes='accepted_rows here validates binary labels only; full feature-quality counts are in full_quality.csv')
    pd.DataFrame([manifest]).to_csv(out/'source_manifest.csv',index=False)
    print('Audited full CSV:',total,'rows; sampled:',len(sample))
    return sample,result

def build_dictionary(columns, feature_csv):
    definitions=pd.read_csv(feature_csv,encoding='utf-8-sig',keep_default_na=False)
    descriptions=dict(zip(definitions['Feature'],definitions['Description']))
    rows=[]
    for c in columns:
        role=feature_role(c); note=''
        if c=='Label': description='Binary ground truth: 0 benign, 1 attack'
        elif c=='Attack': description='Ground-truth attack category; Benign is normal traffic'
        elif c.startswith('__'): description='Generated lineage field; not a predictor'
        else: description=descriptions.get(c,'Not defined in supplied feature dictionary')
        if c=='DURATION_OUT': note='Supplied dictionary repeats client-to-server wording for DURATION_IN/OUT; direction unresolved, preserve original definition.'
        if c=='NUM_PKTS_1024_TO_1514_BYTES': note='Source description contains a text-encoding defect; column name supplies bin boundaries.'
        if c=='DNS_QUERY_ID': note='Transaction identifier; exclude from initial model inputs.'
        if c in {'FLOW_DURATION_MILLISECONDS','DURATION_IN','DURATION_OUT'}:
            note+=' Zero-heavy and boundary-concentrated values require extractor review; retain and plan later sensitivity analysis.'
        rows.append(dict(column=c,role=role,source_description=description,review_note=note,
                         initial_model_input=role in {'numeric_predictor','categorical_predictor','bitmask_predictor'}))
    return pd.DataFrame(rows)

def prepare(raw):
    clean=raw.copy(); names={c:c.strip() for c in clean}
    if len(set(names.values()))!=len(names):raise ValueError('Column-name collision')
    clean=clean.rename(columns=names)
    reason=pd.Series('',index=clean.index,dtype='string'); logs=[]
    for c in clean.select_dtypes(include=['object','string']).columns:
        old=clean[c]; clean[c]=old.astype('string').str.strip().replace('',pd.NA)
    y=pd.to_numeric(clean['Label'],errors='coerce')
    invalid=~y.isin([0,1]) | ~clean['Attack'].isin(ATTACKS)
    expected_attack=clean['Attack'].ne('Benign').fillna(False).astype(int)
    mismatch=y.isin([0,1]) & clean['Attack'].isin(ATTACKS) & (y!=expected_attack)
    reason.loc[invalid|mismatch]='invalid_or_inconsistent_ground_truth'
    clean['Label']=y
    for c in numeric_columns(clean.columns):
        original=clean[c]; v=pd.to_numeric(original,errors='coerce')
        parse=original.notna() & v.isna()
        inf=pd.Series(np.isinf(v.to_numpy(dtype=float,na_value=np.nan)),index=v.index)
        bad=invalid_numeric(v.mask(inf),c) | parse
        reason.loc[bad]=reason.loc[bad]+'; invalid_numeric:'+c
        clean[c]=v.mask(inf)
        logs.append(dict(column=c,parse_failure=int(parse.sum()),infinity_to_missing=int(inf.sum()),
                         domain_invalid=int(invalid_numeric(v.mask(inf),c).sum()),
                         missing_after=int(clean[c].isna().sum())))
    quarantine=clean.loc[reason.ne('')].copy(); quarantine['__reason']=reason.loc[reason.ne('')]
    clean=clean.loc[reason.eq('')].copy(); clean['Label']=clean['Label'].astype('int8')
    numeric=[c for c in clean if feature_role(c)=='numeric_predictor']
    payload=[c for c in raw if not c.startswith('__')]
    duplicate_extra=int(raw.duplicated(payload).sum())
    log=pd.DataFrame([
        dict(issue='invalid_or_inconsistent_values',observed_rows=len(quarantine),modified_rows=len(quarantine),action='quarantine with reason; source preserved'),
        dict(issue='missing_predictor_values',observed_rows=int(clean[numeric_columns(clean.columns)].isna().any(axis=1).sum()),modified_rows=0,action='retain; any learned imputation deferred to training-only pipeline'),
        dict(issue='extra_exact_payload_copies_in_sample',observed_rows=duplicate_extra,modified_rows=0,action='retain pending capture-level event identity review'),
        dict(issue='statistical_extremes',observed_rows=None,modified_rows=0,action='retain; outlier table separately quantifies flags; no global cap or deletion')])
    assert len(clean)+len(quarantine)==len(raw)
    return clean,quarantine,numeric,pd.DataFrame(logs),log,names

def outlier_report(clean,numeric):
    rows=[]
    for c in numeric:
        s=clean[c].dropna(); q1,q3=s.quantile([.25,.75]) if len(s) else (np.nan,np.nan)
        iqr=q3-q1; applicable=pd.notna(iqr) and iqr>0
        flag=(s<q1-1.5*iqr)|(s>q3+1.5*iqr) if applicable else pd.Series(False,index=s.index)
        rows.append(dict(feature=c,nonmissing=len(s),q1=q1,q3=q3,iqr=iqr,
            zero_count=int(s.eq(0).sum()),iqr_applicable=applicable,
            flagged=int(flag.sum()) if applicable else pd.NA,
            policy='retain; no values changed',
            interpretation='candidate extremes, not errors' if applicable else 'zero/undefined IQR: use zero/nonzero frequency and quantiles; no capping/removal'))
    return pd.DataFrame(rows)

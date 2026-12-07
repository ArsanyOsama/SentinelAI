"""SentinelAI Task 2: deterministic row features, exposure-aware split, train-only preprocessing.

No predictive model is selected, instantiated or trained in this module.
"""
from pathlib import Path
import hashlib
import json
import platform
import time
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.utils.validation import check_is_fitted

VERSION='task2-1.0'
RAW_SHA256='05019e3ac8d55b3f074f9f042623bbbb1af2527b8b78558c69353ccb2ccefa3f'
SUSPECT=['FLOW_DURATION_MILLISECONDS','DURATION_IN','DURATION_OUT',
         'SRC_TO_DST_SECOND_BYTES','DST_TO_SRC_SECOND_BYTES',
         'SRC_TO_DST_AVG_THROUGHPUT','DST_TO_SRC_AVG_THROUGHPUT']
BASE_NUMERIC=['IN_BYTES','OUT_BYTES','IN_PKTS','OUT_PKTS','MIN_TTL','MAX_TTL',
    'LONGEST_FLOW_PKT','SHORTEST_FLOW_PKT','MIN_IP_PKT_LEN',
    'RETRANSMITTED_IN_BYTES','RETRANSMITTED_IN_PKTS','RETRANSMITTED_OUT_BYTES',
    'RETRANSMITTED_OUT_PKTS','NUM_PKTS_UP_TO_128_BYTES','NUM_PKTS_128_TO_256_BYTES',
    'NUM_PKTS_256_TO_512_BYTES','NUM_PKTS_512_TO_1024_BYTES','NUM_PKTS_1024_TO_1514_BYTES',
    'TCP_WIN_MAX_IN','TCP_WIN_MAX_OUT','DNS_TTL_ANSWER']
RAW_CATEGORIES=['PROTOCOL','L7_PROTO','ICMP_TYPE','ICMP_IPV4_TYPE','DNS_QUERY_TYPE','FTP_COMMAND_RET_CODE']
RAW_FLAGS=['TCP_FLAGS','CLIENT_TCP_FLAGS','SERVER_TCP_FLAGS']
PORTS=['L4_SRC_PORT','L4_DST_PORT']
SOURCE_INPUTS=BASE_NUMERIC+RAW_CATEGORIES+RAW_FLAGS+PORTS
FORBIDDEN={'Label','Attack','Dataset','IPV4_SRC_ADDR','IPV4_DST_ADDR','DNS_QUERY_ID',
           '__file_sha256','__row_offset'}

def resolve_task1_input(task1_root):
    """Restore only the required cleaned sample from the verified Task 1 evidence ZIP if needed."""
    import zipfile,shutil
    root=Path(task1_root);target=root/'outputs/task1_uq_v3/cleaned_development.parquet'
    if target.is_file():return target
    candidates=[root/'outputs/task1_uq_v3/Task1_Verified_Outputs.zip',
                root/'Task1_Verified_Outputs.zip',root/'outputs/Task1_Verified_Outputs.zip']
    archive=next((p for p in candidates if p.is_file()),None)
    if archive is None:return target
    member='task1_uq_v3/cleaned_development.parquet'
    with zipfile.ZipFile(archive) as z:
        if member not in z.namelist():raise ValueError('Task 1 evidence ZIP lacks the cleaned sample')
        target.parent.mkdir(parents=True,exist_ok=True)
        with z.open(member) as source,target.open('xb') as destination:
            shutil.copyfileobj(source,destination,length=1024*1024)
    print('Restored Task 1 cleaned sample from its existing verified evidence ZIP.')
    return target

def sha256(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(8*1024*1024),b''):h.update(b)
    return h.hexdigest()

def input_frame(df):
    missing=set(SOURCE_INPUTS)-set(df.columns)
    if missing:raise ValueError('Missing source features: '+str(sorted(missing)))
    x=df[SOURCE_INPUTS].copy()
    for c in x:
        original=x[c].astype('string').str.strip().replace('',pd.NA)
        numeric=pd.to_numeric(original,errors='coerce')
        if (original.notna() & numeric.isna()).any():
            raise ValueError('Unexpected nonnumeric token in '+c)
        x[c]=numeric.astype(float).replace([np.inf,-np.inf],np.nan)
        if x[c].dropna().lt(0).any():raise ValueError('Negative nonnegative measurement/code in '+c)
    if not x['PROTOCOL'].dropna().between(0,255).all():raise ValueError('Invalid protocol range')
    for c in PORTS:
        if not x[c].dropna().between(0,65535).all():raise ValueError('Invalid port range')
    for c in RAW_FLAGS:
        s=x[c].dropna()
        if not (s.between(0,255)&s.eq(np.floor(s))).all():raise ValueError('Invalid TCP bitmask')
    assert not FORBIDDEN.intersection(x.columns)
    return x

def safe_ratio(a,b):
    return a.div(b.where(b.ne(0))).replace([np.inf,-np.inf],np.nan)

def categorical_number(s):
    return s.map(lambda v:'__MISSING__' if pd.isna(v) else format(float(v),'.12g'))

def port_band(s):
    values=np.select([s.isna(),s.lt(1024),s.le(49151)],
                      ['missing','well_known_0_1023','registered_1024_49151'],
                      default='dynamic_49152_65535')
    return pd.Series(values,index=s.index,dtype=object)

class RowFeatures(BaseEstimator,TransformerMixin):
    """Target-free feature formulas. No corpus statistics are learned here."""
    def fit(self,X,y=None):
        self.feature_names_in_=np.array(SOURCE_INPUTS,dtype=object)
        self.n_features_in_=len(SOURCE_INPUTS)
        self.output_columns_=self.transform(X.iloc[:1]).columns.to_list()
        return self

    def transform(self,X):
        if set(X.columns)!=set(SOURCE_INPUTS):raise ValueError('Source input contract differs; labels/IDs or missing fields supplied')
        x=input_frame(X); out=pd.DataFrame(index=x.index)
        values=x[BASE_NUMERIC].copy()
        values['total_bytes']=x.IN_BYTES+x.OUT_BYTES
        values['total_packets']=x.IN_PKTS+x.OUT_PKTS
        values['in_mean_packet_bytes']=safe_ratio(x.IN_BYTES,x.IN_PKTS)
        values['out_mean_packet_bytes']=safe_ratio(x.OUT_BYTES,x.OUT_PKTS)
        values['out_in_byte_ratio']=safe_ratio(x.OUT_BYTES,x.IN_BYTES)
        values['out_byte_share']=safe_ratio(x.OUT_BYTES,values.total_bytes)
        values['retrans_in_byte_fraction']=safe_ratio(x.RETRANSMITTED_IN_BYTES,x.IN_BYTES)
        values['retrans_out_byte_fraction']=safe_ratio(x.RETRANSMITTED_OUT_BYTES,x.OUT_BYTES)
        for c in values:out['log1p_'+c]=np.log1p(values[c])
        out['packet_balance']=safe_ratio(x.IN_PKTS-x.OUT_PKTS,values.total_packets)
        out['no_out_packets']=x.OUT_PKTS.eq(0).astype(float)
        out['no_out_bytes']=x.OUT_BYTES.eq(0).astype(float)
        out['no_in_packets']=x.IN_PKTS.eq(0).astype(float)
        for raw,prefix in zip(RAW_FLAGS,['tcp','client_tcp','server_tcp']):
            for bit,name in enumerate(['fin','syn','rst','psh','ack','urg','ece','cwr']):
                present=x[raw].notna() & x.PROTOCOL.notna()
                bits=((x[raw].fillna(0).astype('uint16').to_numpy() >> bit)&1).astype(float)
                out[prefix+'_'+name]=pd.Series(bits,index=x.index).where(x.PROTOCOL.eq(6),0).where(present,np.nan)
        out['cat_protocol']=categorical_number(x.PROTOCOL)
        out['cat_l7_protocol']=categorical_number(x.L7_PROTO)
        out['cat_dns_query_type']=categorical_number(x.DNS_QUERY_TYPE)
        out['cat_ftp_return_code']=categorical_number(x.FTP_COMMAND_RET_CODE)
        out['cat_icmp_type']=categorical_number(x.ICMP_IPV4_TYPE).where(x.PROTOCOL.eq(1),'not_icmp')
        out['cat_icmp_code']=categorical_number(x.ICMP_TYPE.mod(256)).where(x.PROTOCOL.eq(1),'not_icmp')
        out['cat_src_port_band']=port_band(x.L4_SRC_PORT)
        out['cat_dst_port_band']=port_band(x.L4_DST_PORT)
        known={20:'port_20',21:'port_21',22:'port_22',25:'port_25',53:'port_53',80:'port_80',
               110:'port_110',143:'port_143',443:'port_443',445:'port_445',3389:'port_3389'}
        out['cat_dst_known_port']=x.L4_DST_PORT.map(known).fillna('other_port').where(x.L4_DST_PORT.notna(),'missing')
        if np.isinf(out.select_dtypes(include='number').to_numpy()).any():raise ValueError('Engineered infinity')
        return out

    def get_feature_names_out(self,input_features=None):
        check_is_fitted(self,'output_columns_');return np.array(self.output_columns_,dtype=object)

def flow_groups(df):
    """Bidirectional five-tuple proxy, not an authenticated session/capture identifier."""
    a=df['IPV4_SRC_ADDR'].astype('string').str.strip()+':'+df['L4_SRC_PORT'].astype('string').str.strip()
    b=df['IPV4_DST_ADDR'].astype('string').str.strip()+':'+df['L4_DST_PORT'].astype('string').str.strip()
    lo=a.where(a<=b,b); hi=b.where(a<=b,a)
    frame=pd.DataFrame({'endpoint_low':lo,'endpoint_high':hi,
                        'protocol':df['PROTOCOL'].astype('string').str.strip()})
    return pd.util.hash_pandas_object(frame,index=False).to_numpy(dtype='uint64')

def predictor_hash(df):
    engineered=RowFeatures().transform(input_frame(df))
    return pd.util.hash_pandas_object(engineered,index=False).to_numpy(dtype='uint64')

def reserve_fresh_holdout(csv_path,train_raw,out,test_size=20000,chunksize=50000,seed=2026):
    """Select fresh rows without using y, excluding all exposed flow groups and predictor matches.

    Candidate hash matches are excluded conservatively. A hash collision may over-exclude;
    it cannot introduce a known overlap. This is within-source diagnostic evaluation only.
    """
    out=Path(out); out.mkdir(parents=True,exist_ok=True)
    source=sha256(csv_path)
    if source!=RAW_SHA256:raise ValueError('Unexpected raw source SHA256')
    exposed_groups=np.unique(flow_groups(train_raw))
    exposed_features=np.unique(predictor_hash(train_raw))
    signature={'version':VERSION,'source_sha256':source,'seed':seed,'test_size':test_size,
       'train_row_offsets_sha256':hashlib.sha256(np.sort(train_raw['__row_offset'].to_numpy()).tobytes()).hexdigest(),
       'exposed_group_hash':hashlib.sha256(exposed_groups.tobytes()).hexdigest(),
       'exposed_predictor_hash':hashlib.sha256(exposed_features.tobytes()).hexdigest()}
    meta=out/'split_reservation.json'; cached=out/'fresh_test_raw.parquet'
    if meta.exists() and cached.exists():
        info=json.loads(meta.read_text())
        if info['signature']!=signature:raise ValueError('Frozen split differs. Use a new versioned output folder instead of changing the old split.')
        return pd.read_parquet(cached),info
    pool=pd.DataFrame(); rng=np.random.default_rng(seed); seen=0; excluded_groups=0; excluded_features=0
    start=time.perf_counter()
    for chunk in pd.read_csv(csv_path,dtype='string',keep_default_na=False,chunksize=chunksize,on_bad_lines='error'):
        chunk['__row_offset']=np.arange(seen,seen+len(chunk)); seen+=len(chunk)
        g=flow_groups(chunk); group_bad=np.isin(g,exposed_groups)
        excluded_groups+=int(group_bad.sum()); candidate=chunk.loc[~group_bad].copy()
        if candidate.empty:continue
        h=predictor_hash(candidate); feature_bad=np.isin(h,exposed_features)
        excluded_features+=int(feature_bad.sum()); candidate=candidate.loc[~feature_bad].copy()
        candidate['__priority']=rng.random(len(candidate))
        pool=pd.concat([pool,candidate],ignore_index=True).nsmallest(test_size,'__priority')
    if len(pool)!=test_size:raise ValueError('Not enough eligible fresh rows; do not silently weaken exposure exclusions')
    test=pool.drop(columns='__priority').sort_values('__row_offset').reset_index(drop=True)
    test['__file_sha256']=source
    assert not set(flow_groups(test)).intersection(exposed_groups)
    assert not set(predictor_hash(test)).intersection(exposed_features)
    assert not set(test['__row_offset']).intersection(train_raw['__row_offset'])
    info={'signature':signature,'source_rows_scanned':seen,'training_rows':len(train_raw),
          'test_rows':len(test),'exposed_groups':len(exposed_groups),
          'rows_excluded_by_exposed_group':excluded_groups,
          'additional_rows_excluded_by_predictor_match':excluded_features,
          'seconds':time.perf_counter()-start,
          'policy':'Task1-exposed rows stay development/train; fresh sample excludes their bidirectional tuples and engineered predictor hashes; no target-based sampling',
          'limitations':'same source and benchmark scenarios; five-tuple proxy is not capture/time independence; aggregate source labels already audited in Task1; no unseen-network claim'}
    test.to_parquet(cached,index=False); meta.write_text(json.dumps(info,indent=2))
    return test,info

def make_preprocessor(engineered):
    categorical=[c for c in engineered if c.startswith('cat_')]
    binary=[c for c in engineered if c.startswith(('tcp_','client_tcp_','server_tcp_','no_'))]
    numerical=[c for c in engineered if c not in categorical+binary]
    numeric_pipe=Pipeline([('impute',SimpleImputer(strategy='median',add_indicator=True,keep_empty_features=True)),
                           ('scale',StandardScaler())])
    categorical_pipe=Pipeline([('impute',SimpleImputer(strategy='constant',fill_value='__MISSING__',keep_empty_features=True)),
                              ('encode',OneHotEncoder(handle_unknown='ignore',min_frequency=20,
                                                     sparse_output=True,dtype=np.float32))])
    binary_pipe=Pipeline([('impute',SimpleImputer(strategy='constant',fill_value=0,keep_empty_features=True))])
    transform=ColumnTransformer([('numeric',numeric_pipe,numerical),('categorical',categorical_pipe,categorical),
                                 ('binary',binary_pipe,binary)],remainder='drop',sparse_threshold=1.0,
                                 verbose_feature_names_out=True)
    return transform,{'numeric':numerical,'categorical':categorical,'binary':binary}

def change_log(raw_columns):
    rows=[]
    for c in raw_columns:
        if c in {'Label','Attack'}:action='separate target/evaluation metadata';why='ground truth cannot become a predictor'
        elif c.startswith('__') or c=='Dataset':action='separate provenance';why='lineage/splits only'
        elif c in {'IPV4_SRC_ADDR','IPV4_DST_ADDR','DNS_QUERY_ID'}:action='exclude identifier';why='avoid identity memorization; addresses retained only for grouping'
        elif c in SUSPECT:action='exclude from initial feature contract';why='Task1 duration/rate extraction concerns; preserve raw for future sensitivity analysis'
        elif c=='MAX_IP_PKT_LEN':action='exclude redundant candidate';why='equals LONGEST_FLOW_PKT in all Task1 development rows; recheck when adapting new sources'
        elif c in RAW_FLAGS:action='replace with protocol-aware flag bits';why='bitmask arithmetic is not a continuous distance'
        elif c in PORTS:action='replace with fixed bands / named destination port codes';why='bound cardinality and reduce port memorization'
        elif c in RAW_CATEGORIES:action='encode as categories / conditional ICMP codes';why='numeric codes do not imply ordered distance'
        else:action='log1p then train-fitted imputation/scaling';why='nonnegative heavy-tailed measurement; preserve raw separately'
        rows.append({'source_field':c,'action':action,'reason':why})
    return pd.DataFrame(rows)

def validate_matrix(matrix,names):
    matrix=sparse.csr_matrix(matrix)
    if matrix.shape[1]!=len(names):raise ValueError('Feature-name/shape mismatch')
    if not np.isfinite(matrix.data).all():raise ValueError('Processed missing or infinite values')
    if len(set(names))!=len(names):raise ValueError('Duplicate output feature names')
    return matrix

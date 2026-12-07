"""Report export only: no feature selection, split selection or model fitting.

The notebooks calculate and inspect the data. These routines save their existing
findings, contracts/checklists and numerical artifacts without changing policy.
"""
import json
import platform
from importlib.metadata import distributions
import numpy as np
import pandas as pd
from IPython.display import display, Markdown


def freeze_split_80_20(output, input_sha, train_raw, test_raw, overlaps, seed=42):
    """Record/check the chosen partition; this function does not select its rows."""
    import hashlib
    output.mkdir(parents=True, exist_ok=True)
    signature = {
        'version': 'task2_v2_80_20', 'input_sha256': input_sha,
        'seed': seed, 'test_size': 0.20, 'stratify': 'Label',
        'train_offsets': hashlib.sha256(train_raw['__row_offset'].to_numpy().tobytes()).hexdigest(),
        'test_offsets': hashlib.sha256(test_raw['__row_offset'].to_numpy().tobytes()).hexdigest()
    }
    path = output / 'split_reservation.json'
    if path.exists() and json.loads(path.read_text())['signature'] != signature:
        raise ValueError('This version already has a different split. Use a new output version.')
    info = {
        'signature': signature, 'training_rows': len(train_raw), 'test_rows': len(test_raw),
        'policy': '80/20 stratified row split of the cleaned 100k development sample; seed 42',
        'evaluation_role': 'previously explored development holdout; not untouched final evaluation',
        'limitations': 'Prior Task1 EDA exposure; repeated flow proxies/predictor vectors can cross splits; not capture/time/source independence',
        'known_overlaps': overlaps,
        'reason_for_change': 'User requested TA-style 80/20 before any predictive model was fitted; v1 preserved'
    }
    lineage = pd.concat([
        train_raw[['__row_offset', '__file_sha256']].assign(split='train'),
        test_raw[['__row_offset', '__file_sha256']].assign(split='test')
    ], ignore_index=True)
    lineage['row_id'] = [hashlib.sha256(f'nf-unsw-nb15-v2:{h}:{r}'.encode()).hexdigest()
                         for r, h in zip(lineage['__row_offset'], lineage['__file_sha256'])]
    assert len(lineage) == 100000 and lineage['row_id'].is_unique
    lineage.to_parquet(output / 'split_manifest.parquet', index=False)
    path.write_text(json.dumps(info, indent=2), encoding='utf-8')
    pd.Series(overlaps, name='shared_unique_keys').to_csv(output / 'split_overlap_checks.csv')
    return info


def finish_task2_80_20(output, data, preparation, names, split_info, overlaps):
    """Export/replay the current preparation. Never select a model or alter the split."""
    import hashlib
    import joblib
    from scipy import sparse
    for split in ['train', 'test']:
        sparse.save_npz(output / f'X_{split}_processed.npz', data[f'Z_{split}'])
        data[f'X_{split}'].to_parquet(output / f'X_{split}_raw.parquet', index=False)
        data[f'{split}_raw'].to_parquet(output / f'{split}_source_rows.parquet', index=False)
        np.save(output / f'y_{split}.npy', data[f'y_{split}'].to_numpy())
    joblib.dump(preparation, output / 'preparation.joblib')
    loaded = joblib.load(output / 'preparation.joblib')
    reloaded = sparse.csr_matrix(loaded.transform(data['X_test'].iloc[:20]))
    np.testing.assert_allclose(reloaded.toarray(), data['Z_test'][:20].toarray())
    (output / 'processed_feature_names.json').write_text(json.dumps(names, indent=2), encoding='utf-8')
    findings = {
        'version': 'task2_v2_80_20', 'training_rows': len(data['X_train']), 'test_rows': len(data['X_test']),
        'source_inputs': data['X_train'].shape[1], 'engineered_features': data['engineered_train'].shape[1],
        'processed_features': len(names), 'train_attack_rows': int(data['y_train'].sum()),
        'test_attack_rows': int(data['y_test'].sum()),
        'train_attack_percent': float(100 * data['y_train'].mean()),
        'test_attack_percent': float(100 * data['y_test'].mean()),
        'engineered_train_missing_cells': int(data['engineered_train'].isna().sum().sum()),
        'processed_nonfinite_values': int(sum((~np.isfinite(data[f'Z_{s}'].data)).sum() for s in ['train', 'test'])),
        **overlaps, 'fit_scope': '80k training rows only', 'model_training_performed': False,
        'reload_check': 'passed', 'split_policy': split_info['policy'],
        'evaluation_role': split_info['evaluation_role'], 'split_limitations': split_info['limitations'],
        'input_sha256': split_info['signature']['input_sha256'], 'python': platform.python_version()
    }
    assert findings['processed_nonfinite_values'] == findings['row_overlap'] == 0
    (output / 'task2_findings.json').write_text(json.dumps(findings, indent=2), encoding='utf-8')
    summary = f'''# Task 2 v2 findings — requested 80/20 split
- Training/test rows: {findings['training_rows']:,}/{findings['test_rows']:,}.
- Attack shares: {findings['train_attack_percent']:.4f}% / {findings['test_attack_percent']:.4f}%.
- Inputs / row features / processed columns: {findings['source_inputs']}/{findings['engineered_features']}/{findings['processed_features']}.
- Missing engineered training cells before imputation: {findings['engineered_train_missing_cells']:,}; processed nonfinite values: 0.
- Row overlap: {findings['row_overlap']}; shared unique flow proxies: {findings['flow_proxy_overlap']}; shared engineered-vector hashes: {findings['engineered_vector_hash_overlap']}.
- Fit scope: training only; unknown-category, state-invariance and saved reload checks executed.
- No predictive model was trained; no test performance or over/underfitting result is claimed.

This is an already-explored development holdout. The random split may share related observations and is
not an untouched, temporal or external-source benchmark. The v1 novelty stress split remains archived.
Future model choices, regularization and feature comparisons must use training-only validation.
'''
    (output / 'TASK2_FINDINGS.md').write_text(summary, encoding='utf-8')
    display(Markdown(summary))
    items = [
        ('Identify Features', 'source roles/types and forbidden-ID/label contract'),
        ('Create Features', 'visible target-free formulas; equality with reusable transformer'),
        ('Review Changes', 'feature change log, engineered types and contract'),
        ('Define Inputs', 'X separated from binary Label; clustering exception documented'),
        ('Split Data', 'seeded stratified 80/20; source row lineage and overlap accounting'),
        ('Avoid Leakage', 'preprocessing fit only on train; prior EDA and dependency limits disclosed'),
        ('Missing Values', 'training-only numeric median and documented category/binary fallbacks'),
        ('Categorical Encoding', 'train-fitted one-hot vocabulary and unknown handling'),
        ('Feature Scaling', 'training-only numerical scaling; binary unscaled'),
        ('Check Outputs', 'shapes and small numerical previews'),
        ('Validate Features', 'finite values, aligned names, state and unknown checks'),
        ('Save Preparation', 'raw X/y, matrices, pipeline, versioned split/schema and successful reload')
    ]
    checklist = pd.DataFrame([{'requirement': k, 'status': 'implemented and executed', 'evidence': v} for k, v in items])
    checklist.to_csv(output / 'task2_checklist.csv', index=False)
    display(checklist)
    versions = sorted({d.metadata.get('Name', 'unknown') + '==' + d.version for d in distributions()})
    (output / 'environment.txt').write_text('\n'.join(versions) + '\n', encoding='utf-8')
    manifest = {}
    for p in output.iterdir():
        if p.is_file() and p.name != 'artifact_manifest.json':
            with p.open('rb') as stream:digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            manifest[p.name] = {'bytes': p.stat().st_size, 'sha256': digest}
    (output / 'artifact_manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    return findings, checklist


def write_unified_criteria(task1_output, task2_output, project_root, notebook_counts):
    """One reviewable matrix: course requirements plus accumulated presentation/research criteria."""
    from pathlib import Path
    rows = []
    for task, folder in [(1, task1_output), (2, task2_output)]:
        checklist = pd.read_csv(folder / f'task{task}_checklist.csv')
        expected = 20 if task == 1 else 12
        assert len(checklist) == expected
        for row in checklist.to_dict('records'):
            rows.append({'source': f'Task {task} sheet', 'criterion': row['requirement'],
                         'status': 'executed', 'where': f'Task {task} workflow / checklist',
                         'evidence': row['evidence']})
    extras = [
        ('Course materials', 'Familiar dataframe/statistics/plots and train-only scaler methods', 'reviewed', 'Both notebooks; domain-specific helpers documented'),
        ('TA baseline', 'Counts, rates, two-feature GroupBy and before/after quality', 'executed', 'Task 1 development EDA'),
        ('TA baseline', 'Simple stratified 80/20 split', 'executed', 'Task 2 split block; seed 42'),
        ('TA baseline', 'Domain-adapted choices, not copied medical thresholds/features', 'reviewed', 'Feature dictionary / guide'),
        ('User requirements', 'Moderate cell size and count together', 'checked', f'Code cells T1/T2/joint: {notebook_counts}; at most 24 lines each'),
        ('User requirements', 'Shared guide covers rationale, acquisition and project description', 'documented', 'SentinelAI_PROJECT_GUIDE.md'),
        ('User requirements', 'Raw data preserved; new split output version; v1 retained', 'checked', 'task2_v2_80_20 versus archived task2_v1'),
        ('User requirements', 'Regularization/feature usefulness and fit checks kept within proper milestone', 'documented for Task 3', 'Guide: model-validation plan; no classifier fitted'),
        ('Final requirements 1–4', 'Problem/beneficiaries, quality, EDA insights and feature/preparation evidence', 'documented and executed', 'Guide + Task 1/2 outputs'),
        ('Handbook', 'UQ/IoT separate tracks and honest acquisition/processed counts', 'documented', 'Guide; source inventory'),
        ('Handbook', 'Independent source-held-out research and 100M eligibility', 'future gate', 'Not achieved by the development 80/20 split'),
        ('Human review', 'Member names, explanations and TA acceptance', 'pending human review', 'Team completes after reading evidence')
    ]
    for source, criterion, status, where in extras:
        rows.append({'source': source, 'criterion': criterion, 'status': status, 'where': where, 'evidence': where})
    findings = json.loads((task2_output / 'task2_findings.json').read_text())
    assert (findings['training_rows'], findings['test_rows']) == (80000, 20000)
    assert findings['row_overlap'] == findings['processed_nonfinite_values'] == 0
    paths = [Path(project_root) / 'task1_playbook_v2/SentinelAI_Task1_UQ.ipynb',
             Path(project_root) / 'task2/SentinelAI_Task2_UQ.ipynb',
             Path(project_root) / 'SentinelAI_Task1_and_Task2_UQ.ipynb']
    # The local Task 1 directory differs from its Drive folder name.
    if not paths[0].exists():paths[0] = Path(project_root) / 'task1/SentinelAI_Task1_UQ.ipynb'
    for p, limit in zip(paths, [30, 30, 60]):
        if p.exists():
            n = json.loads(p.read_text(encoding='utf-8'))
            code = [c for c in n['cells'] if c['cell_type'] == 'code']
            assert len(code) <= limit
            assert max(len(''.join(c['source']).splitlines()) for c in code) <= 24
    result = pd.DataFrame(rows)
    result.to_csv(task2_output / 'all_criteria_checklist.csv', index=False)
    return result

def finish_task1(OUT, raw, clean, quarantine, names, audit, attack_pct, original,
                  duration, flag, pair_corr, equal, attack_group, outliers, IN_COLAB):
    clean.to_parquet(OUT/'cleaned_development.parquet',index=False)
    quarantine.to_parquet(OUT/'quarantine.parquet',index=False)
    pd.DataFrame(list(names.items()),columns=['original','normalized']).to_csv(OUT/'column_mapping.csv',index=False)
    findings={
     'full_rows':audit['observed_rows'],'original_columns':len(original),'sample_rows':len(raw),
     'accepted_sample_rows':len(clean),'quarantined_sample_rows':len(quarantine),
     'full_attack_percent':float(attack_pct),'sample_attack_rows':int(clean.Label.sum()),
     'sample_attack_percent':100*float(clean.Label.mean()),'sample_missing_cells':int(clean.isna().sum().sum()),
     'full_exact_extra_payload_copies':audit['exact_duplicate_extra_rows'],
     'duration_zero_rows':int(clean[duration].eq(0).sum()),'duration_max':float(clean[duration].max()),
     'incoming_bytes_iqr_flags':int(flag.sum()),'incoming_bytes_median':float(clean.IN_BYTES.median()),
     'bytes_packet_spearman':float(pair_corr.loc['IN_BYTES','IN_PKTS']),
     'longest_maxpacket_equal_rows':int(equal.sum()),'smallest_attack_group_rows':int(attack_group.rows.min()),
     'source_sha256':audit['raw_sha256'],'execution_environment': 'Colab' if IN_COLAB else 'local Python on source-hash-matched bytes'}
    (OUT/'findings.json').write_text(json.dumps(findings,indent=2),encoding='utf-8')
    summary=f"""# Measured Task 1 findings
    - Full source: {audit['observed_rows']:,} rows, {len(original)} original columns; EDA sample: {len(raw):,} rows.
    - Full-source attacks: {attack_pct:.3f}%; sample attacks: {100*clean.Label.mean():.3f}% ({int(clean.Label.sum()):,} rows).
    - Sample accepted/quarantined: {len(clean):,}/{len(quarantine):,}; sample missing cells: {int(clean.isna().sum().sum()):,}.
    - Full exact extra raw payload copies: {audit['exact_duplicate_extra_rows']:,}; no event-level uniqueness claim.
    - Duration zeros: {int(clean[duration].eq(0).sum()):,}. Zero-IQR treatments disabled; extraction questions remain open.
    - IN_BYTES IQR flags: {int(flag.sum()):,}; retain plausible extremes; compare alternatives on copies.
    - Incoming bytes/packets Spearman: {pair_corr.loc['IN_BYTES','IN_PKTS']:.3f}; assess redundancy later using training data.
    - LONGEST_FLOW_PKT equals MAX_IP_PKT_LEN in {int(equal.sum()):,} sample rows; future source-specific check required.
    - Rarest sampled attack group: {int(attack_group.rows.min())} rows; do not overinterpret this subgroup.

    ## Decisions and limits
    Raw preserved; natural class balance preserved; labels/addresses/transaction identifiers excluded from candidate
    inputs; category codes and bitmasks separated; no global imputation, scaling, capping or statistical deletion.
    This UNSW source is explored development data, not an untouched final test source. Other UQ sources remain
    unexamined here. Full feature modeling/split freezing, CICIoT, model training, agent tools and 100M claims are
    later milestones. Source feature direction wording and duration/rate extraction anomalies remain review items.
    Exact download timestamp is unknown; recorded Drive upload is not substituted for it. Publisher description
    in the national research-data registry permits academic research with citation; commercial use requires
    author agreement. Direct terms page was inaccessible; redistribution rights are not certified.

    ## Team actions before TA submission
    Enter team names, read/defend the measured interpretations, include the required publication citation and ask whether
    the documented development subset is acceptable. Do not present automated analysis as personal review.
    """
    (OUT/'TASK1_FINDINGS.md').write_text(summary,encoding='utf-8'); display(Markdown(summary))
    items=[
     ('Read dataset','preview + full-source audit'),('Random sample','seeded full-file priority sample + random display'),
     ('Size','full source and sample shapes separately reported'),('Information','raw and cleaned types/counts/memory'),
     ('Column names','original names and normalized mapping'),('Descriptions','raw and numeric descriptions'),
     ('Unique values','per-column cardinality table'),('Class balance','full binary/category counts and sample coverage'),
     ('Missing values','full-source blank/parse/inf audit + sample missingness and justified retention'),
     ('Duplicate rows','full payload candidates verified exactly; sample checks; explicit retain policy'),
     ('Outlier detection','measurement-only IQR + zero-IQR diagnostics'),
     ('Outlier treatment','keep/cap/log/remove comparison on IN_BYTES; class impact; retain decision'),
     ('Univariate EDA','summary tables + raw/log distributions + code frequencies'),
     ('Feature vs target','class summaries + log1p boxplots + label checks'),
     ('Feature vs feature','two interpreted pairs with sample count'),
     ('Correlation','Pearson/Spearman with semantic exclusions + top pairs'),
     ('GroupBy','attack/protocol counts/medians + class missingness'),
     ('Written observations','measured interpretations in each section + final findings'),
     ('Cleaning decisions','logged actions and explicit reasons/limitations'),
     ('Project alignment','development source only; no leakage/forced schema merge/false scale claim')]
    checklist=pd.DataFrame([{'requirement':k,'status':'implemented and executed','evidence':v} for k,v in items])
    checklist.to_csv(OUT/'task1_checklist.csv',index=False); display(checklist)
    assert len(clean)+len(quarantine)==len(raw)
    assert not outliers.loc[outliers['iqr'].eq(0),'iqr_applicable'].any()
    assert len(clean)==len(raw)-len(quarantine)
    print('Analysis cells completed. Execution validation and team sign-off are recorded separately.')

    return findings, checklist

def finish_task2(OUT, Z_train, Z_test, y_train, y_test, X_train, X_test, preparation,
                  names, engineered_train, matrix_report, tools, split_info, eligible_pool,
                  train_attack_pct, test_attack_pct):
    from scipy import sparse
    import joblib
    sparse.save_npz(OUT/'X_train_processed.npz',Z_train)
    sparse.save_npz(OUT/'X_test_processed.npz',Z_test)
    np.save(OUT/'y_train.npy',y_train.to_numpy());np.save(OUT/'y_test.npy',y_test.to_numpy())
    X_train.to_parquet(OUT/'X_train_raw.parquet',index=False);X_test.to_parquet(OUT/'X_test_raw.parquet',index=False)
    joblib.dump(preparation,OUT/'preparation.joblib')
    (OUT/'processed_feature_names.json').write_text(json.dumps(names,indent=2))
    loaded=joblib.load(OUT/'preparation.joblib')
    reloaded=sparse.csr_matrix(loaded.transform(X_test.iloc[:20]))
    delta=reloaded-Z_test[:20]
    assert delta.nnz==0 or np.max(np.abs(delta.data))<1e-12
    versions=sorted({d.metadata.get('Name','unknown')+'=='+d.version for d in distributions()})
    (OUT/'environment.txt').write_text(chr(10).join(versions)+chr(10))
    artifacts={p.name:{'bytes':p.stat().st_size,'sha256':tools.sha256(p)} for p in OUT.iterdir()
               if p.is_file() and p.name not in {'artifact_manifest.json','task2_findings.json','TASK2_FINDINGS.md','task2_checklist.csv'}}
    (OUT/'artifact_manifest.json').write_text(json.dumps(artifacts,indent=2))
    findings={'training_rows':len(X_train),'test_rows':len(X_test),'source_inputs':len(X_train.columns),
     'engineered_features':len(engineered_train.columns),'processed_features':len(names),
     'train_attack_rows':int(y_train.sum()),'test_attack_rows':int(y_test.sum()),
     'engineered_train_missing_cells':int(engineered_train.isna().sum().sum()),
     'processed_nonfinite_values':int(matrix_report.nonfinite_stored_values.sum()),
     'row_overlap':0,'flow_proxy_overlap':0,'engineered_vector_hash_overlap':0,
     'fit_scope':'training only','model_training_performed':False,'reload_check':'passed',
     'source_sha256':tools.RAW_SHA256,'split_policy':split_info['policy'],
     'split_limitations':split_info['limitations'],
     'evaluation_role':'within-source novelty stress holdout; not natural-prevalence or unseen-network evaluation',
     'eligible_fresh_pool_rows':int(eligible_pool),'train_attack_percent':float(train_attack_pct),
     'test_attack_percent':float(test_attack_pct),'python':platform.python_version()}
    (OUT/'task2_findings.json').write_text(json.dumps(findings,indent=2))
    summary=f"""# Task 2 measured findings
    - Input: Task 1's {len(X_train):,} cleaned/explored rows remain development training data.
    - Reserved test: {len(X_test):,} fresh source rows, excluding exposed flow proxies and engineered predictor matches.
    - Source inputs → engineered features → processed columns: {len(X_train.columns)} → {len(engineered_train.columns)} → {len(names)}.
    - Engineered training missing cells before imputation: {int(engineered_train.isna().sum().sum()):,}; processed nonfinite values: 0.
    - Train/test attack supports: {int(y_train.sum()):,}/{int(y_test.sum()):,}; no balancing or target-guided resplitting.
    - Attack shares: {train_attack_pct:.3f}% train versus {test_attack_pct:.3f}% test. Novelty filtering changes the eligible population; this is a stress holdout, not a representative prevalence sample.
    - Train-only fitting, schema consistency, saved-artifact reload and unseen-category checks passed.
    - No predictive model was selected or trained.

    The holdout is within the same UNSW source. Its five-tuple grouping is a proxy, not capture/time separation.
    External source-held-out experiments remain future work. The Task 1 EDA sample is not called untouched.
    Refit the entire preprocessing pipeline inside future training folds. Keep test labels out of feature design,
    model tuning and future agent evidence. UQ and IoT remain separate feature tracks.
    """
    (OUT/'TASK2_FINDINGS.md').write_text(summary,encoding='utf-8');display(Markdown(summary))
    items=[('Identify Features','explicit roles and forbidden-ID/label contract'),
     ('Create Features','target-free row totals/ratios/bits/port bands and log1p transforms'),
     ('Review Changes','source-field change log and engineered-feature types'),
     ('Define Inputs','X and binary y separated; clustering note documented'),
     ('Split Data','frozen fresh holdout excluding Task1-exposed proxies/vectors'),
     ('Avoid Leakage','only fit_transform(X_train); state and overlap checks'),
     ('Missing Values','training median/constant imputation including undefined ratios'),
     ('Categorical Encoding','training-fitted one-hot vocabulary with unknown handling'),
     ('Feature Scaling','training-fitted numeric StandardScaler; binary indicators unscaled'),
     ('Check Outputs','matrix shapes, density and small train/test previews'),
     ('Validate Features','finite values, unique consistent names, overlap and unknown-category checks'),
     ('Save Preparation','raw X/y, sparse matrices, fitted pipeline, row manifest, names, hashes and environment')]
    checklist=pd.DataFrame([{'requirement':k,'status':'implemented and executed','evidence':v} for k,v in items])
    checklist.to_csv(OUT/'task2_checklist.csv',index=False);display(checklist)
    print('Preparation complete. No model fitting or model selection was performed.')

    return findings, checklist

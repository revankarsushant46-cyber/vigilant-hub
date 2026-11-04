"""Optional local Streamlit console backed by hosted Netlify persistence."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pandas as pd
import requests
import streamlit as st
from hub.database import HubStorage
from hub.analyzer import compute_confusion_matrix, cluster_failure_signatures, classify

st.set_page_config(page_title='Vigilant Telemetry Hub', layout='wide')
st.title('Vigilant · Telemetry & Evaluation Hub')
st.caption('Local compute. Shared insight. Model artifacts never enter the hub.')
view = st.sidebar.radio('Workspace', ['Evaluation runs', 'Failure explorer', 'Regression gate'])
file = st.sidebar.file_uploader('Upload telemetry', type=['jsonl'])
if file and st.sidebar.button('Upload & analyze'):
    try:
        if file.size > 4 * 1024 * 1024: st.error('Maximum upload: 4 MB')
        else: HubStorage().upload(file.name, file.getvalue()); st.success('Telemetry ingested'); st.rerun()
    except Exception: st.error('Upload failed. Check the telemetry service and record contract.')
if view == 'Regression gate':
    st.subheader('94-model baseline verification')
    st.info('Requires an unprivileged local FastAPI adapter and ~/run_eval_94.py. Promotion requires zero FP, FN, ERR, and TIMEOUT.')
    if st.button('Run baseline verification'):
        try:
            result = requests.post('http://127.0.0.1:8000/api/v1/regression/verify', timeout=130).json()
            st.write(result.get('status')); st.code(result.get('raw_output_tail',''))
        except Exception: st.error('Local verification service unavailable.')
    st.stop()
try: runs = HubStorage().runs()
except Exception: st.error('Hosted telemetry service unavailable.'); st.stop()
if not runs: st.info('Upload JSONL telemetry to start your evaluation history.'); st.stop()
run = st.selectbox('Evaluation run', runs, format_func=lambda r:f"{r['run_id'][:12]} · {r['timestamp']}")
records = run['records']; metrics = compute_confusion_matrix(records)
for column, (label,value) in zip(st.columns(6), list(metrics.items())[:6]): column.metric(label,value)
if view == 'Evaluation runs':
    st.subheader('Latency distribution')
    frame = pd.DataFrame(records)
    frame['layer'] = frame.latency_s.apply(lambda t:'Static (<0.1s)' if t<.1 else 'Sandbox / other')
    frame['bin_s'] = (frame.latency_s / .05).astype(int) * .05
    st.bar_chart(frame.groupby(['bin_s','layer']).size().unstack(fill_value=0))
    st.dataframe(pd.DataFrame([{k:v for k,v in r.items() if k!='records'} for r in runs]), use_container_width=True)
else:
    outcome = st.selectbox('Outcome', ['All failures','FP','FN','ERR','TIMEOUT','UNKNOWN'])
    failures = [r for r in records if classify(r) not in ('TP','TN') and (outcome=='All failures' or classify(r)==outcome)]
    st.dataframe(pd.DataFrame(failures), use_container_width=True)
    if failures:
        sample = st.selectbox('Inspect sample', failures, format_func=lambda r:r['model_name'])
        st.text(sample['summary']); st.json(sample['features'])
    st.subheader('Root-cause clusters'); st.dataframe(pd.DataFrame(cluster_failure_signatures(records)))

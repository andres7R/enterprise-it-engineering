"""Local browser dashboard. No external APIs or telemetry."""
import csv
import io
import json
from pathlib import Path
import streamlit as st
from migration_toolkit import assess
from planner import plan

ROOT=Path(__file__).resolve().parent
SCHEMAS={"vms":["vm_id","vcpus","ram_mib","storage_gib","source_network","ip"],
         "flavors":["name","vcpus","ram_mib"],
         "networks":["source_network","target_network","target_cidr"],
         "dependencies":["vm_id","depends_on"]}
def parse_csv(data, fields, empty=False):
    if len(data)>2_000_000:
        raise ValueError("CSV exceeds 2 MB")
    reader=csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
    if reader.fieldnames!=fields:
        raise ValueError("Expected header: "+",".join(fields))
    rows=[]
    for row in reader:
        if None in row or any(v is None or not v.strip() for v in row.values()):
            raise ValueError("Missing or extra CSV fields")
        rows.append({k:v.strip() for k,v in row.items()})
        if len(rows)>5000:
            raise ValueError("Maximum 5000 rows per file")
    if not rows and not empty:
        raise ValueError("Empty inventory")
    return rows

def csv_export(rows):
    out=io.StringIO()
    writer=csv.DictWriter(out,fieldnames=list(rows[0]))
    writer.writeheader()
    for row in rows:
        clean={}
        for k,v in row.items():
            v=";".join(v) if isinstance(v,list) else v
            if isinstance(v,str) and v.lstrip().startswith(("=","+","-","@")):
                v="'"+v
            clean[k]=v
        writer.writerow(clean)
    return out.getvalue()

def main():
    st.set_page_config(page_title="Migration Studio",page_icon="☁️",layout="wide")
    st.title("Cloud Migration Studio")
    st.caption("Enterprise IT Engineering • Andrés Ramírez • Offline planning workspace")
    st.info("Synthetic demo only. Run locally; do not upload corporate inventories to public deployments.")
    with st.sidebar:
        st.header("Scenario")
        mode=st.radio("Data source",["Synthetic demo","Upload synthetic CSVs"])
        files={}
        if mode=="Upload synthetic CSVs":
            for k in SCHEMAS:
                files[k]=st.file_uploader(k+".csv",type="csv",key=k)
        st.header("Available target quota")
        cpu=st.number_input("vCPU",min_value=0,value=16,step=1)
        ram=st.number_input("RAM MiB",min_value=0,value=32768,step=1024)
        disk=st.number_input("Storage GiB",min_value=0,value=500,step=1)
        st.header("Wave constraints")
        mv=st.number_input("VMs per wave",min_value=1,value=2)
        mc=st.number_input("vCPU per wave",min_value=1,value=8)
        md=st.number_input("GiB per wave",min_value=1,value=200)
    try:
        data={}
        for k,fields in SCHEMAS.items():
            if mode=="Synthetic demo":
                raw=(ROOT/"examples"/(k+".csv")).read_bytes()
            elif files.get(k):
                raw=files[k].getvalue()
            elif k=="dependencies":
                raw=(",".join(fields)+"\n").encode()
            else:
                st.warning("Upload all three required inventories to continue.")
                return
            data[k]=parse_csv(raw,fields,k=="dependencies")
        report=assess(data["vms"],data["flavors"],data["networks"],
                      dict(vcpus=cpu,ram_mib=ram,storage_gib=disk))
        waves=plan(report,data["dependencies"],mv,mc,md)
    except (ValueError,TypeError,KeyError,OSError) as exc:
        st.error(str(exc))
        return
    a,b,c,d=st.columns(4)
    a.metric("Inventory",report["summary"]["total"])
    b.metric("Ready for review",report["summary"]["total"]-report["summary"]["blocked"])
    c.metric("Blocked",report["summary"]["blocked"])
    d.metric("Waves",len(waves["waves"]))
    for warning in report["warnings"]:
        st.warning(warning+" — review before migration")
    overview,inventory,schedule,exports=st.tabs(["Capacity","VM assessment","Wave planner","Export"])
    with overview:
        for key,unit in [("vcpus","vCPU"),("ram_mib","MiB"),("storage_gib","GiB")]:
            r=report["capacity"][key]
            st.subheader(key.replace("_"," ").upper())
            st.caption(f'{r["demand"]:,} / {r["quota"]:,} {unit} • remaining {r["remaining"]:,}')
            st.progress(min(1.0,r["demand"]/r["quota"]) if r["quota"] else float(bool(r["demand"])))
    with inventory:
        status=st.selectbox("Filter",["All","ready_for_review","blocked"])
        rows=[r for r in report["vms"] if status=="All" or r["status"]==status]
        st.dataframe(rows,use_container_width=True,hide_index=True)
    with schedule:
        st.caption("Dependencies must complete in earlier waves. Planning is not execution approval.")
        if waves["waves"]:
            st.dataframe(waves["waves"],use_container_width=True,hide_index=True)
        if waves["excluded"]:
            st.warning("Unscheduled VMs")
            st.json(waves["excluded"])
    with exports:
        st.download_button("Assessment JSON",json.dumps(report,indent=2),"assessment.json","application/json")
        st.download_button("Assessment CSV",csv_export(report["vms"]),"assessment.csv","text/csv")
        st.download_button("Wave plan JSON",json.dumps(waves,indent=2),"waves.json","application/json")
    st.caption("No live integrations. Quotas and dependencies are assumptions; validate independently.")

if __name__=="__main__":
    main()

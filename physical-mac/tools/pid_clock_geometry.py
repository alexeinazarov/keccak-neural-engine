"""Sideband clock geometry only. Never used to classify log rows or gate placement.

Use the same outward integer time and wall quantization bounds as the fixed
endpoint diagnostic. Affine feasibility eliminates the intercept using exact
rational pair inequalities; no fitted event time, tolerance or interpolation.
"""
from fractions import Fraction

PHASES=("after_compile","after_load",*(f"idle_{i}" for i in range(6)))
ALL_PHASES=("before",*PHASES,"after")


def need(ok):
    if not ok:raise ValueError("invalid series")


def uint(x):
    return type(x) is int and 0<=x<2**64


def floor(t,n,d):
    return t*n//d


def ceil(t,n,d):
    return -((-t*n)//d)


def intersection(bands):
    return max(a for a,b in bands),min(b for a,b in bands)


def band_result(bands):
    a,b=intersection(bands)
    return dict(state="FEASIBLE" if a<=b else "DISJOINT",
                width_ns=max(0,b-a),separation_ns=max(0,a-b))


def affine(rectangles):
    """For each x∈[l,h], y∈[w,v], require existence of a positive-rate
    affine line y=a+k*x intersecting every rectangle. For fixed k>0,
    allowable a lies in [w-k*h,v-k*l]. Eliminate a by requiring every
    lower endpoint <= every upper endpoint. No numerical fitting.
    """
    lower=Fraction(0)
    upper=None
    for l,h,w,v in rectangles:
        for ll,hh,ww,vv in rectangles:
            coefficient=ll-h
            rhs=vv-w
            if coefficient==0:
                if rhs<0:return dict(state="INFEASIBLE")
            elif coefficient>0:
                bound=Fraction(rhs,coefficient)
                upper=bound if upper is None else min(upper,bound)
            else:
                lower=max(lower,Fraction(rhs,coefficient))
    if upper is not None and (upper<=0 or lower>upper):
        return dict(state="INFEASIBLE")
    # Outward rounding of relative rate (parts per billion, not absolute
    # times/intercept). 1e9*(k-1) is diagnostic only.
    lo=(lower-1)*10**9
    hi=(upper-1)*10**9 if upper is not None else None
    return dict(state="FEASIBLE",rate_delta_ppb_lower=lo.numerator//lo.denominator,
                rate_delta_ppb_upper=-((-hi.numerator)//hi.denominator) if hi is not None else None,
                rate_lower_open=lower==0)


def step(rectangles,labels):
    """One instantaneous offset change at an unsampled gap. Both sides
    must independently admit a constant offset. All ordered sample gaps
    (including within a cluster) are evaluated; no point estimate.
    """
    bands=[(w-h,v-l) for l,h,w,v in rectangles]
    possible=between=within=gaps=positive=negative=zero=zero_only=nonzero=0
    min_jump=None
    max_jump=None
    for i in range(1,len(bands)):
        # Equal closed x bounds leave no independently resolved gap.
        if rectangles[i-1][1]>=rectangles[i][0]:continue
        gaps+=1
        a,b=intersection(bands[:i]);c,d=intersection(bands[i:])
        if a>b or c>d:continue
        possible+=1
        between+=int(labels[i-1]!=labels[i]);within+=int(labels[i-1]==labels[i])
        low=c-b;high=d-a
        positive+=int(high>0);negative+=int(low<0);zero+=int(low<=0<=high)
        zero_only+=int(low==high==0);nonzero+=int(low<0 or high>0)
        distance=max(0,low,-high)
        maximum=max(abs(low),abs(high))
        min_jump=distance if min_jump is None else min(min_jump,distance)
        max_jump=maximum if max_jump is None else max(max_jump,maximum)
    return dict(state="FEASIBLE" if nonzero else "ZERO_ONLY" if possible else "INFEASIBLE" if gaps else "NO_RESOLVED_GAP",
                resolved_gaps=gaps,skipped_unresolved_gaps=len(bands)-1-gaps,feasible_gaps=possible,
                nonzero_compatible_gaps=nonzero,zero_only_gaps=zero_only,
                between_cluster_gaps=between,within_cluster_gaps=within,
                minimum_abs_jump_ns=min_jump,maximum_abs_jump_ns=max_jump,
                positive_compatible_gaps=positive,negative_compatible_gaps=negative,zero_compatible_gaps=zero)


# Three rates are fixed before any observation. They are hypotheses, not a
# correction applied to events or an estimate from the all-sample affine fit.
RATE_PPM=(("ZERO_PPM",0),("POS_500_PPM",500),("NEG_500_PPM",-500))
RATE_SCALE=1_000_000


def rate_holdout(rectangles,labels):
    """Endpoint calibration (8) and held-out middle (32), same intercept set.

    For y=a+k*x, k=(10^6+ppm)/10^6, eliminate denominators by forming
    [10^6*w-(10^6+ppm)*h, 10^6*v-(10^6+ppm)*l]. All comparisons below
    are exact integers in millionths of a nanosecond. Only widths and
    separations are reported, rounded outward to ns for presentation.
    Do not choose an intercept from the middle and call it a prediction.
    """
    base=dict(scope="PREDECLARED_RATES_ENDPOINT_CALIBRATION_ONLY",strict_gate_effect="NONE",
              cause="UNRESOLVED",hypothesis="UNRESOLVED")
    endpoint_labels=["before"]*4+["after"]*4
    full_labels=[p for p in ALL_PHASES for _ in range(4)]
    if labels==endpoint_labels and len(rectangles)==8:
        middle=False
    elif labels==full_labels and len(rectangles)==40:
        middle=True
    else:
        return dict(base,state="INSUFFICIENT_OR_INVALID_SERIES")
    # Rectangles came through the caller's validated phase/clock checks.
    # This additional guard prevents partial/invalid direct use.
    if any(type(r) not in (tuple,list) or len(r)!=4 or not all(type(v) is int for v in r)
           or r[0]>r[1] or r[2]>r[3] for r in rectangles):
        return dict(base,state="INSUFFICIENT_OR_INVALID_SERIES")
    def geometry(lo,hi):
        return dict(state="FEASIBLE" if lo<=hi else "DISJOINT",
                    width_ns_ceil=ceil(max(0,hi-lo),1,RATE_SCALE),
                    separation_ns_ceil=ceil(max(0,lo-hi),1,RATE_SCALE))
    result={};cal_count=0;transfer_count=0;compatible=[]
    for label,ppm in RATE_PPM:
        k=RATE_SCALE+ppm
        bands=[(RATE_SCALE*w-k*h,RATE_SCALE*v-k*l) for l,h,w,v in rectangles]
        endpoints=bands[:4]+bands[-4:]
        clo,chi=intersection(endpoints)
        cal_ok=clo<=chi;cal_count+=int(cal_ok)
        item=dict(ppm=ppm,calibration=geometry(clo,chi),holdout=None,combined=None,
                  heldout_validation="NOT_TESTED_MISSING_MIDDLE",individually_compatible=None,
                  individual_conflicts=None,all_calibration_intercepts_retained=None)
        if middle:
            held=bands[4:-4]
            hlo,hhi=intersection(held)
            flo,fhi=max(clo,hlo),min(chi,hhi)
            item.update(holdout=geometry(hlo,hhi),combined=geometry(flo,fhi))
            if not cal_ok:
                item["heldout_validation"]="NOT_TESTED_CALIBRATION_FAILED"
            else:
                matched=sum(max(clo,lo)<=min(chi,hi) for lo,hi in held)
                item.update(individually_compatible=matched,individual_conflicts=len(held)-matched,
                            all_calibration_intercepts_retained=hlo<=clo<=chi<=hhi)
                # Independent per-row overlap is necessary but insufficient:
                # require ONE common intercept for all 32 held-out samples
                # and the frozen calibration interval.
                if flo>fhi:
                    item["heldout_validation"]="HELDOUT_CONTRADICTION"
                else:
                    transfer_count+=1;compatible.append(label)
                    item["heldout_validation"]="ALL_CALIBRATED_INTERCEPTS_RETAINED" if item["all_calibration_intercepts_retained"] else "COMMON_INTERCEPT_SUBSET"
        result[label]=item
    out=dict(base,state="FULL_SERIES_EVALUATED" if middle else "ENDPOINT_ONLY",
             calibration_samples=8,heldout_samples=32 if middle else 0,
             calibration_compatible_rates=cal_count,
             heldout_compatible_rates=transfer_count if middle else None,rates=result)
    if not middle:
        out["verdict"]="INSUFFICIENT_HELDOUT"
    elif not cal_count:
        out["verdict"]="NO_CALIBRATION_CANDIDATE"
    elif not transfer_count:
        out["verdict"]="NO_HELDOUT_GENERALIZATION"
    elif transfer_count>1:
        out["verdict"]="MULTIPLE_COMPATIBLE_RATES"
    else:
        out["verdict"]="ONE_CALIBRATED_RATE_CONSISTENT_WITH_HELDOUT" if cal_count==1 else "ONE_TRANSFERABLE_AMONG_MULTIPLE_CALIBRATION_CANDIDATES"
        out["hypothesis"]={"ZERO_PPM":"FLAT_COMPATIBLE",
                           "POS_500_PPM":"POSITIVE_500_PPM_COMPATIBLE",
                           "NEG_500_PPM":"NEGATIVE_500_PPM_COMPATIBLE"}[compatible[0]]
    return out


# Retain only bounded, independently translated wall/absolute rectangles.
# The capture deadline is 45 s; a larger fixed export cap leaves room for
# boundary overhead without exposing epochs, boot time or absolute offsets.
RELATIVE_SPAN_NS=120_000_000_000
RELATIVE_BRACKET_NS=1_000_000_000


def validate_relative_bounds(value):
    """Return canonical data or None; no raw timestamps/identities/extra keys."""
    if type(value) is not dict or set(value)!={"version","wall_resolution_ns","rectangles"}:
        return None
    q=value["wall_resolution_ns"];rows=value["rectangles"]
    if type(value["version"]) is not int or value["version"]!=1 or type(q) is not int or q not in (1,1000):
        return None
    if type(rows) is not list or len(rows)!=40:return None
    previous=-1
    for row in rows:
        if type(row) is not list or len(row)!=4 or any(type(v) is not int or abs(v)>RELATIVE_SPAN_NS for v in row):
            return None
        l,h,w,v=row
        if not (0<=l<=h and l>=previous and h-l<=RELATIVE_BRACKET_NS and
                v-w==q-1 and w%q==0):
            return None
        previous=l
    if rows[0][0]!=0 or rows[0][2]!=0 or rows[-1][1]<=0:return None
    # Outward rounding can overlap adjacent brackets by up to a timebase tick;
    # phase chronology was checked on raw ticks before deriving this record.
    if any(a[1]>b[1] for a,b in zip(rows,rows[1:])):return None
    return dict(version=1,wall_resolution_ns=q,rectangles=[r.copy() for r in rows])


def relative_bounds(rectangles,q):
    if len(rectangles)!=40:return None
    x0,_,y0,_=rectangles[0]
    return validate_relative_bounds(dict(version=1,wall_resolution_ns=q,
        rectangles=[[l-x0,h-x0,w-y0,v-y0] for l,h,w,v in rectangles]))


def strict_consistency(groups,calls,n,d,q,rectangles,continuous_bands):
    """Fixed-clock proof checks on the measured host brackets only.
    No extra guard, no affine/step admission. Never returns raw endpoints.
    """
    wall_bands=[(w-h,v-l) for l,h,w,v in rectangles]
    def cont_result(bands):
        lo,hi=intersection(bands)
        # Native tick offsets converted conservatively to width/separation.
        return dict(state="FEASIBLE" if lo<=hi else "DISJOINT",
                    width_ns=ceil(max(0,hi-lo),n,d),separation_ns=ceil(max(0,lo-hi),n,d))
    raw=[r for phase,rows in groups for r in rows]
    valid_calls=all(uint(c.get("start_continuous")) and uint(c.get("end_continuous"))
                    and c["start_continuous"]<c["end_continuous"] for c in calls)
    cont_order=valid_calls and all(c["end_continuous"]<=e["start_continuous"] for c,e in zip(calls,calls[1:]))
    call_cycle=cont_order
    if call_cycle:
        for phase,rows in groups:
            for r in rows:
                t=r["continuous"]
                if not all(t<c["start_continuous"] or t>c["end_continuous"] for c in calls):
                    call_cycle=False
                if phase in ("before","after_compile","after_load"):
                    call_cycle &= t<calls[0]["start_continuous"]
                elif phase=="after":call_cycle &= t>calls[-1]["end_continuous"]
                else:
                    i=int(phase.split("_")[1]);call_cycle &= t>calls[i]["end_continuous"]
                    if i<5:call_cycle &= t<calls[i+1]["start_continuous"]
    call_bands=[]
    if valid_calls:
        call_bands=[(c["end_continuous"]-c["end_absolute"],
                     c["start_continuous"]-c["start_absolute"]) for c in calls]
    by_phase={}
    index=0
    for phase,rows in groups:
        length=len(rows)
        by_phase[phase]=dict(samples=length,wall=band_result(wall_bands[index:index+length]),
                             continuous=cont_result(continuous_bands[index:index+length]))
        index+=length
    return dict(schema="pid-fixed-series-v1",wall_resolution_ns=q,
                checked_calls=len(calls),call_bracket_count=len(call_bands),
                endpoint_elapsed_ns=ceil(raw[-1]["absolute_after"]-raw[0]["absolute_before"],n,d),
                series_elapsed_ns=rectangles[-1][1]-rectangles[0][0],
                elapsed_rounding_bound_ns=ceil(1,n,d)+1 if q==1000 else 1,
                phase_order_valid=[p for p,rows in groups]==list(ALL_PHASES),
                # inspect() has already independently checked sample chronology,
                # absolute prediction timing and phase/ordinal association.
                absolute_order_valid=True,continuous_order_valid=bool(cont_order),
                continuous_cycle_valid=bool(call_cycle),
                wall_order_valid=all(a["wall_ns"]<b["wall_ns"] if q==1 else a["wall_ns"]<=b["wall_ns"] for a,b in zip(raw,raw[1:])),
                wall_grid_valid=q==1 or all(r["wall_ns"]%q==0 for r in raw),
                samples_per_phase=by_phase,
                wall=band_result(wall_bands),
                continuous_samples=cont_result(continuous_bands),
                continuous_with_calls=cont_result(continuous_bands+call_bands) if valid_calls else dict(state="UNAVAILABLE"),
                max_wall_sample_width_ns=max(b-a for a,b in wall_bands),
                max_continuous_sample_width_ns=max(ceil(b-a,n,d) for a,b in continuous_bands),
                max_continuous_call_width_ns=max(ceil(max(0,b-a),n,d) for a,b in call_bands) if call_bands else None)


def inspect(capture):
    """Accept bounded sideband only; older records remain endpoint-only.
    A schedule/version mismatch or samples outside intended host idle windows
    returns an explicit diagnostic refusal, not an altered strict decision.
    """
    base=dict(scope="CLOCK_SERIES_HYPOTHESES_ONLY",placement="UNRESOLVED",
              strict_gate_effect="NONE",cause="UNRESOLVED",
              rate_holdout=dict(state="INVALID_OR_UNQUALIFIED_CLOCK",strict_gate_effect="NONE",cause="UNRESOLVED"))
    try:
        n,d,q=(capture.get(k) for k in ("timebase_numer","timebase_denom","wall_resolution_ns"))
        need(uint(n) and uint(d) and 0<n<2**32 and 0<d<2**32 and type(q) is int and q in (1,1000))
        anchors=capture.get("anchors");need(type(anchors) is list and len(anchors)==8)
        need([a.get("phase") for a in anchors]==["before"]*4+["after"]*4)
        mid=capture.get("clock_clusters",[])
        version=capture.get("clock_series_version")
        need(type(mid) is list and len(mid)<=8)
        if version is None and not mid:
            groups=[("before",anchors[:4]),("after",anchors[4:])]
            base["sample_scope"]="ENDPOINT_ONLY"
        elif type(version) is int and version==1:
            if len(mid)!=8 or any(type(c) is not dict or c.get("phase")!=p or c.get("status")!="COLLECTED" for c,p in zip(mid,PHASES)):
                return dict(base,state="SERIES_INCOMPLETE",sample_scope="INTERMEDIATE_INCOMPLETE",clusters_received=len(mid),
                            rate_holdout=dict(state="INSUFFICIENT_OR_INVALID_SERIES",strict_gate_effect="NONE",cause="UNRESOLVED"))
            groups=[("before",anchors[:4])]+[(c["phase"],c.get("samples")) for c in mid]+[("after",anchors[4:])]
            base["sample_scope"]="INTERMEDIATE_COMPLETE"
        else:return dict(base,state="SERIES_UNSUPPORTED",rate_holdout=dict(state="UNSUPPORTED_SERIES",strict_gate_effect="NONE",cause="UNRESOLVED"))
        calls=capture.get("calls")
        need(type(calls) is list and len(calls)==6 and all(type(c) is dict and type(c.get("index")) is int and c["index"]==i and c.get("exact") is True
             and uint(c.get("start_absolute")) and uint(c.get("end_absolute")) and c["start_absolute"]<c["end_absolute"] for i,c in enumerate(calls)))
        need(all(c["end_absolute"]<=e["start_absolute"] for c,e in zip(calls,calls[1:])))
        rectangles=[];labels=[];cluster_results={}
        continuous_bands=[];previous=-1;prev_c=-1
        for phase,rows in groups:
            need(type(rows) is list and len(rows)==4)
            current=[]
            for row in rows:
                need(type(row) is dict and ("phase" not in row or row.get("phase")==phase))
                a,h,c,w=(row[k] for k in ("absolute_before","absolute_after","continuous","wall_ns"))
                need(all(uint(x) for x in (a,h,c,w)) and previous<=a<=h and prev_c<c)
                # The actual sample bracket must be outside every measured
                # prediction, including the sideband at idle phases.
                need(all(h<=call["start_absolute"] or a>=call["end_absolute"] for call in calls))
                if phase in ("before","after_compile","after_load"):need(h<=calls[0]["start_absolute"])
                elif phase=="after":need(a>=calls[-1]["end_absolute"])
                else:
                    i=int(phase.split("_")[1]);need(a>=calls[i]["end_absolute"])
                    if i<5:need(h<=calls[i+1]["start_absolute"])
                need(q!=1000 or w%1000==0)
                previous=h;prev_c=c
                l=floor(a,n,d);r=ceil(h+(q==1000),n,d)
                rectangle=(l,r,w,w+q-1)
                rectangles.append(rectangle);current.append((w-r,w+q-1-l));labels.append(phase)
                continuous_bands.append((c-h,c-a))
            cluster_results[phase]=band_result(current)
        # A downward wall jump may be physically possible; order is tested
        # through model feasibility rather than assumed. Existing fixed gate
        # independently retains its original wall-order checks.
        constant=band_result([(w-h,v-l) for l,h,w,v in rectangles])
        af=affine(rectangles);st=step(rectangles,labels)
        if constant["state"]=="FEASIBLE":verdict="CONSTANT_COMPATIBLE"
        elif af["state"]=="FEASIBLE" and st["state"]=="FEASIBLE":verdict="AFFINE_AND_STEP_AMBIGUOUS"
        elif st["state"]=="NO_RESOLVED_GAP" or (st["state"]!="FEASIBLE" and st["skipped_unresolved_gaps"]):
            verdict="STEP_UNRESOLVED_AMONG_TESTED"
        elif af["state"]=="FEASIBLE":verdict="AFFINE_COMPATIBLE_ONLY_AMONG_TESTED"
        elif st["state"]=="FEASIBLE":verdict="STEP_COMPATIBLE_ONLY_AMONG_TESTED"
        else:verdict="NEITHER_TESTED_MODEL_FEASIBLE"
        cont=band_result(continuous_bands)
        # Continuous offsets above are native ticks; never expose absolute
        # offsets. Report just whether the fixed continuous bridge fits.
        strict=strict_consistency(groups,calls,n,d,q,rectangles,continuous_bands) if base["sample_scope"]=="INTERMEDIATE_COMPLETE" else None
        return dict(base,state="DESCRIPTIVE_ONLY",wall_resolution_ns=q,clusters=len(groups),
                    samples=len(rectangles),elapsed_ns=rectangles[-1][1]-rectangles[0][0],
                    continuous_state=cont["state"],clusters_by_phase=cluster_results,
                    constant=constant,affine=af,step=st,verdict=verdict,strict_consistency=strict,
                    rate_holdout=rate_holdout(rectangles,labels),
                    relative_bounds=relative_bounds(rectangles,q))
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError):
        return dict(base,state="SERIES_INVALID")

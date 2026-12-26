"""Shared, standard-library result archive rules; no arbitrary extraction."""
import hashlib,json,re,stat,zipfile,math,datetime
from pathlib import PurePosixPath

ROOT_FILES={'BUILD.json','run.json','summary.json'}
CELL_FILES={'host.json','binding.json','plan.json','name-hints.json','exact.json','failure.json','untraced.json','report.json','cpu-plain.json','gpu-plain.json','predict-failure.json','cpu-failure.json','gpu-failure.json'}
DIAGNOSTICS={'CoreML','Metal','CPU','GPU','Combined','CPUCombined','GPUCombined'}
LABELS={'Control','R8','C8','W8','V8','R32','C32','V32','W32','W1'}
POLICIES={'CPU_ONLY','CPU_AND_NE','CPU_AND_GPU','ALL'}
DEVICE_TAG=re.compile(r'(?:mac-[0-9a-f]{12}|unlabeled)\Z')
RUN_ID=re.compile(r'[0-9a-f]{32}\Z')
SHA=re.compile(r'[0-9a-f]{64}\Z')
COMMIT=re.compile(r'[0-9a-f]{40}\Z')
CELL=re.compile(r'\d{2}-(Control|[RCVW](?:1|8|32))-(CPU_ONLY|CPU_AND_NE|CPU_AND_GPU|ALL)\Z')
PRIVATE_KEYS={'username','user_name','hostname','host_name','computername','computer_name','serialnumber','serial_number','hardware_uuid','platform_uuid','user_uuid','home_directory','ip_address','mac_address','account_name','email','device_name','device_serial','full_name','local_path'}


def require(condition,reason):
    if not condition:raise ValueError(reason)


def evidence_path(name):
    p=PurePosixPath(name)
    if p.is_absolute() or p.as_posix()!=name or '\\' in name or any(x.startswith('.') for x in p.parts):return False
    if len(p.parts)==1:return name in ROOT_FILES
    if not p.parts or not CELL.fullmatch(p.parts[0]):return False
    if len(p.parts)==2:return p.parts[1] in CELL_FILES
    if len(p.parts)==3:
        return (p.parts[1]=='vectors' and p.parts[2]=='expected.json') or (p.parts[1] in DIAGNOSTICS and p.parts[2] in {'index.json','traced.json','predict-failure.json','cpu-failure.json','gpu-failure.json'})
    return False


def no_private_fields(v):
    # Conservative guard for expected generated JSON, not a universal anonymizer.
    if isinstance(v,dict):
        for k,x in v.items():
            require(k.lower() not in PRIVATE_KEYS,'Personal identifier field excluded: '+k)
            no_private_fields(x)
    elif isinstance(v,list):
        for x in v:no_private_fields(x)
    elif isinstance(v,str):
        require(not re.search(r'(?:/Users/|/home/|/private/var/folders/|[A-Za-z]:\\Users\\|file://|[\w.+-]+@[\w.-]+\.[A-Za-z]{2,})',v),'Personal filesystem path or email excluded')


def decode_public(data):
    def unique(pairs):
        values=dict(pairs)
        require(len(values)==len(pairs),'Duplicate JSON key')
        return values
    def finite(token):
        x=float(token)
        require(math.isfinite(x),'Non-finite JSON number')
        return x
    value=json.loads(data.decode('utf-8'),object_pairs_hook=unique,parse_float=finite,parse_constant=finite)
    no_private_fields(value)
    return value


def read_archive(archive,max_total=128*1024**2):
    with zipfile.ZipFile(archive) as z:
        names=z.namelist();require(len(names)==len(set(names)) and 'SHA256SUMS' in names,'Duplicate or missing manifest')
        require(len(names)<=500,'Unexpected archive membership count')
        for inf in z.infolist():
            require(inf.filename==inf.orig_filename and not inf.is_dir() and stat.S_IFMT(inf.external_attr>>16) in (0,stat.S_IFREG),'Unsafe receipt member')
            require(not (inf.flag_bits&1) and inf.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED),'Unsupported compression or encryption')
            require(inf.file_size<=40_000_000,'Receipt member exceeds Git file budget')
        require(sum(x.file_size for x in z.infolist())<=max_total,'Receipt exceeds total budget')
        manifest={};raw=z.read('SHA256SUMS')
        for line in raw.decode('utf-8').splitlines():
            h,name=line.split('  ',1)
            require(SHA.fullmatch(h) and evidence_path(name) and name not in manifest,'Unsafe or unexpected manifest member')
            manifest[name]=h
        require(set(names)==set(manifest)|{'SHA256SUMS'},'Manifest inventory differs')
        data={};objects={}
        for name,h in manifest.items():
            b=z.read(name);require(hashlib.sha256(b).hexdigest()==h,'Receipt hash mismatch: '+name)
            objects[name]=decode_public(b);data[name]=b
    return data,objects,raw


def hardware_provenance(data):
    """Optional controlled manufacturing metadata; never query serial numbers."""
    allowed={'model_introduction_year','chip_fabrication_month','chip_fabrication_country','chip_process_designation','chip_packaging_country','mac_assembly_month','mac_assembly_country','source'}
    require(isinstance(data,dict) and set(data)<=allowed,'Unsupported hardware provenance field')
    out={k:data.get(k) for k in sorted(allowed)}
    for key in ('chip_fabrication_month','mac_assembly_month'):
        require(out[key] is None or isinstance(out[key],str) and re.fullmatch(r'20\d\d-(0[1-9]|1[0-2])',out[key]) and out[key]<=datetime.date.today().strftime('%Y-%m'),'Use known past/present YYYY-MM or null: '+key)
    # ISO 3166-1 alpha-2 assigned codes; anonymous country granularity only.
    countries=set('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'.split())
    for key in ('chip_fabrication_country','chip_packaging_country','mac_assembly_country'):
        require(out[key] is None or isinstance(out[key],str) and out[key] in countries,'Use ISO two-letter country code or null: '+key)
    y=out['model_introduction_year'];require(y is None or type(y) is int and 2020<=y<=datetime.date.today().year,'Invalid model year')
    node=out['chip_process_designation'];require(node is None or isinstance(node,str) and re.fullmatch(r'(?:(?:TSMC|Samsung|Intel) )?(?:N[0-9]{1,2}[A-Z]{0,2}|[0-9]{1,2}(?:\.[0-9])? ?nm|[0-9]{1,2}A)',node,re.I),'Use a conventional process designation or null; other provenance requires manual review')
    require(out['source'] in (None,'participant-reported','public-documentation'),'Invalid provenance source')
    if any(v is not None for k,v in out.items() if k!='source'):require(out['source'] is not None,'Identify provenance source')
    return out

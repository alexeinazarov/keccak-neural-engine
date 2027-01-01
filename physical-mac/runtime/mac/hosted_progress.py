"""Non-authoritative, privacy-bounded console only for the hosted recorder."""
import time
from telemetry_diag import Journal

# Parent-process deadline only: the Instruments recording limit remains 45 s.
RECORD_TOOL_TIMEOUT_SECONDS=150

# Fixed messages, not trace/command names. A stage is announced BEFORE its
# checks finish; none of these announcements attests completion.
STAGES={
    'PRECHECK':'Checking hosted preconditions and sealed build.',
    'TEMPLATE':'Preparing the approved trace-template check.',
    'LIST_TEMPLATES':'Inspecting available template names.',
    'LIST_INSTRUMENTS':'Inspecting available instrument names.',
    'HELP_RECORD':'Checking the recorder command capabilities.',
    'OBSERVER_START':'Starting the independent signpost observer.',
    'RECORD':f'Recording the fixed CPU control (tool deadline {RECORD_TOOL_TIMEOUT_SECONDS} s).',
    'OBSERVER_TAIL':'Checking the terminal observer sentinel.',
    'RECORD_CHECK':'Checking recording and receipt availability.',
    'VERIFY_OUTPUTS':'Verifying exact control outputs.',
    'CLOCK_ANCHORS':'Checking receipt clock anchors.',
    'RECEIPT':'Checking producer identity and interval bounds.',
    'OBSERVER_INVENTORY':'Inventorying retained observer files.',
    'OBSERVER_REPLAY':'Rechecking observer bytes and endpoints.',
    'CENSUS':'Beginning table census (180 s shared export budget).',
    'TOC_EXPORT':'Exporting the table directory (deadline 30 s).',
    'TOC_PARSE':'Parsing the retained table directory.',
    'TOC_ENUM':'Enumerating table instances.',
    'TOC_HASH':'Checking table-directory identity.',
    'TOC_IDENTITIES':'Checking table-instance identities.',
    'CENSUS_SUMMARY':'Finishing table census.',
    'EXPORT_AUDIT':'Auditing completed table exports.',
    'INDEX_WRITE':'Saving the private detailed index.',
    'INDEX_READ':'Rechecking the detailed index.',
    'TOC_DIGEST':'Rechecking directory bytes.',
    'TOC_PARSE_RECHECK':'Reparsing the retained directory.',
    'TOC_INSTANCES':'Checking the instance roster.',
    'TABLE_COVERAGE':'Checking table coverage and omissions.',
    'PRIMARY_BIND':'Binding primary tables to their export selectors.',
    'SELECTOR_ECHO':'Checking selector echoes.',
    'ROW_SCREEN':'Screening literal field locations.',
    'LOCATOR_WRITE':'Saving the private location receipt.',
    'XML_BIND':'Rechecking table bindings.',
    'COREML_ROWS':'Checking Core ML row availability.',
    'OBSERVER_RECHECK':'Rechecking retained observer bytes.',
    'ROW_SCREEN_ONLY':'Checking the final diagnostic-only receipt.'
}
TABLE_STAGES={'TABLE_ADMISSION','TABLE_EXPORT','TABLE_BYTES','TABLE_HASH','TABLE_PARSE'}
FAMILIES={'os','os_args','coreml','process','cpu','loss','ane','gpu','gpu_submit','other'}
RESULTS={'rows','empty','time_omitted','disk_omitted','export_failed','oversize','parse_failed'}
MAX_STAGE_LINES=64
MAX_TABLE_LINES=400
MIN_TABLE_INTERVAL_MS=1000


def integer(value,maximum):
    return type(value) is int and 0<=value<=maximum


def seconds(ms):
    return f'{ms/1000:.3f}s' if integer(ms,3600000) else 'unknown'


class HostedJournal(Journal):
    """The detailed Journal is authoritative. Console state is never serialized.

    Deliberately opt in only at the hosted CLI entry. No extra collection, no
    progress line per raw row, no arbitrary names, arguments, or paths.
    """
    def __init__(self,path,*,sink,clock=time.monotonic):
        self._sink=sink
        self._stage_lines=0
        self._table_lines=0
        self._last_table={'start':-MIN_TABLE_INTERVAL_MS,'finish':-MIN_TABLE_INTERVAL_MS}
        self._selection=None
        self._unknown=False
        self._number={}
        self._finished=set()
        self._exported=0
        super().__init__(path,clock=clock)
        self._safe(self._stage,'PRECHECK')

    def _safe(self,fn,*args):
        if self._sink is None:return
        try:fn(*args)
        except Exception:
            # Closed, broken or malformed console must not change the
            # detailed receipt, workload result, or original failure.
            self._sink=None

    def _elapsed(self):
        return max(0,int(1000*(self.clock()-self.t0)))

    def _emit(self,text):
        # A human lives in this console; the CLI's JSON remains on stdout.
        print(f'[hosted-recorder +{seconds(self._elapsed())}] {text}',file=self._sink,flush=True)

    def _stage(self,stage):
        if self._stage_lines>=MAX_STAGE_LINES:return
        # The table loop has its own admission/outcome logging. Avoid five
        # repetitive lines for every exported table.
        if type(stage) is str and stage in TABLE_STAGES:return
        name=stage if type(stage) is str and stage in STAGES else 'UNKNOWN_STAGE'
        if name=='UNKNOWN_STAGE':
            if self._unknown:return
            self._unknown=True
        message=STAGES.get(name,'Unrecognized progress stage (details remain private).')
        if name=='CENSUS_SUMMARY' and self._selection is not None:
            message+=f' Selected outcomes {len(self._finished)}/{self._selection}, exports parsed {self._exported}.'
        self._stage_lines+=1
        self._emit(f'{name}: {message}')

    def mark(self,stage):
        super().mark(stage)
        self._safe(self._stage,stage)

    def selection(self,total,selected):
        self._safe(self._selection_line,total,selected)

    def _selection_line(self,total,selected):
        if self._selection is not None or not integer(total,512) or not integer(selected,total):return
        self._selection=selected
        self._emit(f'Table directory: {total} instances; {selected} selected export candidates, {total-selected} not selected by filter.')

    def item(self,item):
        # super().outcome() calls this override after replacing the journal
        # slot. Report only the retained row, never the incoming schema.
        super().item(item)
        self._safe(self._table,self.data['tables'][-1])

    def _table(self,row):
        if self._selection is None:return
        ordinal=row.get('ordinal')
        if not integer(ordinal,512) or ordinal==0:return
        state=row.get('status')
        if state=='planned':
            if ordinal not in self._number and len(self._number)<self._selection:
                self._number[ordinal]=len(self._number)+1
            return
        n=self._number.get(ordinal)
        if n is None:return
        group=row.get('family')
        family=group if type(group) is str and group in FAMILIES else 'other'
        if type(state) is not str:return
        if state=='running':
            event='start'
            text=(f'Table {n}/{self._selection} ({family}): exporting; '
                  f'budget at admission {seconds(row.get("budget_left_ms"))}, '
                  f'tool deadline {seconds(row.get("limit_ms"))}.')
        elif state in RESULTS:
            if ordinal in self._finished:return
            self._finished.add(ordinal)
            self._exported+=int(state in ('rows','empty'))
            event='finish'
            text=f'Table {n}/{self._selection} ({family}): outcome={state}'
            if state in ('rows','empty'):
                count=row.get('rows')
                text+=f', parsed rows={count}' if integer(count,256*1024**2) else ', parsed row count unknown'
            text+=f', export time {seconds(row.get("elapsed_ms"))}; budget at admission {seconds(row.get("budget_left_ms"))}.'
        else:return
        now=self._elapsed()
        if self._table_lines>=MAX_TABLE_LINES or now-self._last_table[event]<MIN_TABLE_INTERVAL_MS:return
        self._last_table[event]=now
        self._table_lines+=1
        self._emit(text)

    def finish_console(self,done):
        # Called by the actual CLI only after its final receipt reread and
        # validation or recorded failure, not before a possible last check.
        self._safe(self._terminal,done)

    def _terminal(self,done):
        phase=self.data.get('phase')
        phase=phase if type(phase) is str and phase in STAGES else 'UNKNOWN_STAGE'
        if done:
            self._emit('End: diagnostic-only receipt checked; transport and placement remain unresolved.')
        else:
            # category() emits a fixed internal vocabulary. Guard again here
            # to ensure an external value cannot become a console annotation.
            from recorder_notice import REASONS
            reason=self.data.get('reason')
            reason=reason if type(reason) is str and reason in REASONS else 'UNKNOWN'
            self._emit(f'End: stopped at {phase}; reason={reason}. Detailed receipt retained; no placement claim.')

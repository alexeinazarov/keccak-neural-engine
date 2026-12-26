"""Start with a header. Fill measurements, then freeze them into a blank review. No verdict is preapproved."""
from device import read,sha,tree,dump
from pathlib import Path
import sys
def setup(path):
    assert not (path/'review.json').exists()
    p=path/'intervals.csv'
    if not p.exists():
        p.write_text("iteration,device,first_op,last_op,signpost,execution,mapping,start_ns,end_ns\n")
        print('Add independently established annotations, then run again.');return
    if len(p.read_text().splitlines())<2:raise ValueError('Missing annotations')
    review=dict(binding=sha(path.parent/'binding.json'),index=sha(path/'index.json'),intervals=sha(p),raw_trace=tree(path/'activity.trace')[0],
        method='',auditor_role='',clock_alignment='',independent_review=False,physical_mac_confirmed=False,complete_computational_coverage=False,
        same_process_and_clock=False,no_event_loss=False,controls_identifiable=False,no_unresolved_partitions=False)
    dump(path/'review.json',review)
    print('Independent review required. Leave unproved items false.')
if __name__=='__main__':setup(Path(sys.argv[1]))

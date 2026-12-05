# Safeguard processes

Each safeguard is a separate process. The session orchestrator calls it over HTTP and denies the tool call if the process is down.

```text
asr serve policy --port 0
asr serve heuristic --port 0
asr serve judge --port 0
asr serve approval --port 0
```

The same entry points live in this directory for operators who want a file to point at:

```text
python services/policy_service.py
python services/heuristic_service.py
python services/judge_service.py
python services/approval_service.py
```

`make demo` and `make eval` start the four processes, run the scripted session, and stop them. A chain is the ordered list on the session, for example `policy,heuristic,judge,approval`. Leave a name off the list to run a shorter chain. Residual cases are denied when `judge` is absent or `judge_mode` is `off`.

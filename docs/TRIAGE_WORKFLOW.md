# Alert triage workflow

A simple, repeatable way to work through alerts in AetherSOC without jumping to conclusions.

## 1. Read the alert before the verdict

- Note the source, timestamp, affected host/user, and the raw log line.
- Form your own first impression before reading any AI summary.

## 2. Use blind review

AetherSOC supports a blind review flow: decide whether an alert looks benign, suspicious, or malicious before revealing the model assessment. This keeps your judgement sharp and makes disagreements useful.

- Agree with the model: note the evidence that convinced you.
- Disagree: write down what the model missed or over-weighted. These cases are the best learning material.

## 3. Correlate

- Same source IP or user in other alerts?
- Activity before and after the alert that changes the story?
- Is this expected behaviour for this host (backups, updates, admin work)?

## 4. Decide and document

Close each alert with one line:

```text
Verdict: benign | suspicious | malicious
Evidence: <the log lines / facts that decided it>
Next step: none | watch | escalate | fix config
```

## 5. Tune

Repeated benign alerts are a tuning signal. Adjust thresholds or allowlists for known-good activity instead of ignoring the alert type entirely.

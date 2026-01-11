# Lab 01: Endpoint Telemetry Validation Using Sysmon and Microsoft Defender

## Overview

This lab validates endpoint process creation telemetry using Sysmon by triggering an antivirus detection with the standardized EICAR test string. The objective was to observe how endpoint protection behavior impacts logging visibility and to document the resulting artifacts as a SOC analyst would during an investigation.  
My initial assumption was that a blocked “malware-like” execution attempt would still leave a clean process-creation trail in Sysmon, and I wanted to confirm whether prevention happens *before* or *after* telemetry is generated.

## Objectives

- Validate Sysmon process creation logging
- Observe Microsoft Defender detection behavior
- Identify gaps between execution attempts and telemetry
- Capture and analyze endpoint artifacts
- Document findings in a SOC style format

At this point, I suspected the key learning would be a mismatch between what I *attempted* to run and what Sysmon could actually record when execution is prevented.

## Environment

- **Operating System:** Windows 10 Virtual Machine
- **Host Platform:** Intel NUC
- **Security Tools:**
  - Microsoft Defender Antivirus
  - Sysmon (Sysinternals)
- **Logging Tools:**
  - Windows Event Viewer
- **Analysis Tools:**
  - PowerShell
  - VirusTotal

I chose this environment instead of a heavier EDR stack because I wanted a baseline many SOC teams encounter (Defender + Sysmon) with fewer variables affecting outcomes.

## Background

EICAR (European Institute for Computer Antivirus Research) provides a standardized test string designed to trigger antivirus detection without executing malicious code. The string is commonly used to validate antivirus and endpoint detection workflows. Detection can occur during file creation, file access, or execution depending on endpoint security controls.  
At this point, I suspected Defender might trigger at multiple points (creation vs access vs execution), and that timing would determine whether Sysmon ever logs a process event.

## Hypothesis

Attempting to execute a file containing the EICAR test string will trigger Microsoft Defender detection and generate Sysmon process creation telemetry under **Event ID 1**.  
What I was expecting to see was an Event ID 1 record tied to the execution attempt. What I would have done if this failed was pivot to a more controlled execution method (PowerShell) to isolate whether the blocker was the method, file type, or prevention timing.

---

## Actions Performed

### Step 1: Sysmon Installation

Sysmon was installed and configured to capture process creation events.  
My initial assumption was that once Sysmon was installed, any execution path that successfully launched would be reflected in Event ID 1.

![Sysmon installation completed (Sysmon64.exe -accepteula -i)](screenshots/02_sysmon_installed.png)

---

### Step 2: EICAR File Creation Using Notepad

An EICAR test file was created using Notepad and saved locally. Execution was attempted after renaming the file extension.  
At this point, I suspected Notepad creation would be allowed but execution would trigger Defender immediately. What I was expecting to see was Sysmon logging the execution attempt (if a process spawned).

![Creating the EICAR test string in Notepad and saving as a .txt file](screenshots/04_eicar_created.png)

![Renaming the file extension to test execution behavior](screenshots/15_new_file_rename.png)

![File renamed to eicar_test.com on disk](screenshots/08_file_renamed.png)

---

### Step 3: Initial Detection and Telemetry Review

Microsoft Defender detected and blocked the EICAR test string. Sysmon Event ID 1 logs showed Notepad execution rather than the test file.  
This result was unexpected, so I reframed the question from “Did Sysmon log it?” to “Did the process ever start?” I ruled out Sysmon failure because Event ID 1 logs were still being generated, just not for the file I expected.

![Execution attempt blocked (Notepad warning + Defender toast notification)](screenshots/09_execution_attempt.png)

![Microsoft Defender Protection History showing the detection/quarantine activity](screenshots/05_defender_history.png)

![Sysmon Event ID 1 showing Notepad as the process (file creation context vs execution)](screenshots/11_sysmon_process_create.png)

---

### Step 4: Troubleshooting Execution Behavior

File extension visibility settings were adjusted in File Explorer to confirm the file was not executing as expected. Execution attempts continued to be blocked prior to process creation.  
At this point, I suspected there could be a “false failure” caused by extension confusion, so I validated what Windows was actually attempting to run. To isolate whether prevention timing was the cause of missing telemetry, I temporarily toggled Real-time protection off during troubleshooting and planned to re-enable it after validation.

![Troubleshooting control behavior: Real-time protection was toggled off temporarily](screenshots/07_settings_change.png)

---

### Step 5: EICAR Execution via PowerShell

The EICAR test was recreated using PowerShell. After adjusting the execution policy, the script was successfully executed.  
I chose this approach instead of continuing with double-click execution because PowerShell offers clearer execution context and makes parent process telemetry easier to validate.

![Adjusting PowerShell ExecutionPolicy for the current session (Process scope)](screenshots/17_ps1.png)

![Executing the EICAR test script via PowerShell](screenshots/18_ps2.png)

---

### Step 6: Sysmon Telemetry Validation

Sysmon Event ID 1 logs confirmed PowerShell as the executing process, providing the expected process creation telemetry.  
At this point, I suspected the key factor was *when* Defender intervenes—if it blocks before a process spawns, Sysmon cannot log a process that never existed.

![Sysmon Event ID 1 confirming PowerShell process creation telemetry](screenshots/19_ps_event_id.png)

---

## Artifacts Collected

### Sysmon Logs

- Event ID 1 process creation entries
- Parent and child process relationships

My initial assumption was that Sysmon would tell the “full story,” but I learned it only tells the story of processes that actually start.

### File Hash

SHA256 hash generated using PowerShell:

```powershell
Get-FileHash "C:\Users\Victim 1\Desktop\eicar_test.ps1" -Algorithm SHA256
```

The SHA256 observed during collection:

`ADA49DA5BF9671B10B7152305E5E8858BFFB3EEC935D0ECE759CE65CEB1BA45F`

![SHA256 hash generated with Get-FileHash in PowerShell](screenshots/20_hash.png)

### VirusTotal Analysis

The SHA256 hash was submitted to VirusTotal and detections were observed as expected due to the standardized nature of the EICAR test string.  
I chose this approach instead of relying only on local alerts because VirusTotal provides external confirmation and baseline expectation for known test indicators.

![VirusTotal lookup using the SHA256 hash](screenshots/21_virustotal.png)

---

## Analysis

Initial execution attempts failed to generate process creation telemetry because Microsoft Defender intercepted the EICAR test string before execution occurred. As a result, Sysmon only logged the execution of Notepad, which was responsible for file creation rather than execution. Using PowerShell allowed controlled execution and successfully generated the required telemetry.  
This result was unexpected, so I updated my mental model: prevention-first controls can reduce visibility for process-creation telemetry if execution never starts. I ruled out Sysmon misconfiguration because other Event ID 1 entries were present and consistent.

This behavior aligns with modern endpoint protection strategies that prioritize prevention over post execution detection. If the PowerShell method also failed, I would have tested alternate launch vectors (cmd, wscript/cscript, scheduled task, or a different file type) to determine whether blocking was happening at creation, access, or spawn time.

---

## Lessons Learned

- Endpoint prevention may block execution before telemetry is generated
- Process creation logs depend on successful execution
- Alternate execution methods can be used to validate logging pipelines
- Accurate endpoint visibility requires understanding control behavior

At this point, I suspected the most important SOC takeaway is that “no Sysmon Event ID 1” does not always mean “no execution attempt occurred.”

---

## Next Steps

- Simulate suspicious PowerShell behavior
- Analyze parent-child process relationships
- Expand detection testing to persistence techniques
- Build additional endpoint-focused labs

I chose this direction instead of jumping straight to heavier malware simulation because I want repeatable validation steps that mirror SOC triage: verify telemetry first, then escalate complexity.








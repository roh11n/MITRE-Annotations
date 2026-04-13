"""
Behavioral Anchor Queries for TH-Agent v3
Platform-specific detection queries for MITRE ATT&CK techniques
"""

BEHAVIORAL_ANCHORS = {
    "T1059.001": {
        "sigma": """sel:
  Image|endswith:
    - '\\\\powershell.exe'
    - '\\\\pwsh.exe'
  CommandLine|contains:
    - 'IEX'
    - 'Invoke-Expression'
    - 'DownloadString'
    - '-EncodedCommand'
    - '-enc '
    - '-bypass'
    - 'FromBase64String'
    - 'Net.WebClient'
    - 'Invoke-WebRequest'
    - '-windowstyle hidden'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe","pwsh.exe")
| where ProcessCommandLine has_any ("IEX","Invoke-Expression","DownloadString","Net.WebClient","FromBase64String","-EncodedCommand","-enc ","-bypass","-windowstyle hidden","Invoke-WebRequest","Start-BitsTransfer","Reflection.Assembly","-nop")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA256
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| FileName=/powershell\\.exe|pwsh\\.exe/i
| CommandLine=/IEX|Invoke-Expression|DownloadString|Net\\.WebClient|FromBase64String|-EncodedCommand|-enc |-bypass|Invoke-WebRequest|-windowstyle\\s+hidden/i
| table([@timestamp,ComputerName,UserName,FileName,CommandLine,ParentImageFileName,SHA256HashData])
| sort(@timestamp,order=desc,limit=500)""",
        "sentinelone": """src.process.image.path contains "powershell" OR src.process.image.path contains "pwsh"
AND (tgt.process.cmdline contains "IEX" OR tgt.process.cmdline contains "Invoke-Expression" OR tgt.process.cmdline contains "DownloadString" OR tgt.process.cmdline contains "FromBase64String" OR tgt.process.cmdline contains "-EncodedCommand" OR tgt.process.cmdline contains "-enc " OR tgt.process.cmdline contains "-bypass" OR tgt.process.cmdline contains "Net.WebClient")
| columns event.time as Timestamp, agent.name as Endpoint, src.process.user as Username, src.process.image.path as Process, src.process.cmdline as CommandLine, src.process.image.sha256 as SHA256
| sort -Timestamp | limit 500""",
    },
    "T1059.003": {
        "sigma": """sel:
  Image|endswith: '\\\\cmd.exe'
  CommandLine|contains:
    - '/c del '
    - '/c echo '
    - '/c reg '
    - '/c net '
    - '/c sc '
    - '/c wmic '
    - '/c vssadmin'
    - '/c bcdedit'
    - '/c schtasks'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "cmd.exe"
| where ProcessCommandLine has_any ("/c del","/c reg ","/c net ","/c sc ","/c wmic","/c vssadmin","/c bcdedit","/c schtasks","/c echo ")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ImageFileName="*\\\\cmd.exe"
| CommandLine=/\\/c\\s+(del|reg\\s|net\\s|sc\\s|wmic|vssadmin|bcdedit|schtasks)/i
| table([@timestamp,ComputerName,UserName,CommandLine,ParentImageFileName])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcName CONTAINS ANYCASE "cmd.exe"
| TgtProcCmdLine CONTAINS ANYCASE "/c del" OR TgtProcCmdLine CONTAINS ANYCASE "/c reg " OR TgtProcCmdLine CONTAINS ANYCASE "/c net " OR TgtProcCmdLine CONTAINS ANYCASE "/c sc " OR TgtProcCmdLine CONTAINS ANYCASE "/c wmic" OR TgtProcCmdLine CONTAINS ANYCASE "/c vssadmin"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1059.005": {
        "sigma": """sel_script:
  Image|endswith:
    - '\\\\wscript.exe'
    - '\\\\cscript.exe'
sel_office:
  ParentImage|endswith:
    - '\\\\winword.exe'
    - '\\\\excel.exe'
  Image|endswith:
    - '\\\\wscript.exe'
    - '\\\\cscript.exe'
    - '\\\\powershell.exe'
    - '\\\\cmd.exe'
condition: sel_script or sel_office""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("wscript.exe","cscript.exe") or (InitiatingProcessFileName in~ ("winword.exe","excel.exe") and FileName in~ ("wscript.exe","cscript.exe","powershell.exe","cmd.exe"))
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ImageFileName IN ("*\\\\wscript.exe","*\\\\cscript.exe") OR (ParentBaseFileName IN ("winword.exe","excel.exe") AND ImageFileName IN ("*\\\\wscript.exe","*\\\\powershell.exe","*\\\\cmd.exe"))
| table([@timestamp,ComputerName,ParentBaseFileName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| (TgtProcName CONTAINS ANYCASE "wscript.exe" OR TgtProcName CONTAINS ANYCASE "cscript.exe") OR (SrcProcName CONTAINS ANYCASE "winword.exe" AND TgtProcName CONTAINS ANYCASE "powershell")
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1047": {
        "sigma": """sel_wmic:
  Image|endswith: '\\\\wmic.exe'
  CommandLine|contains:
    - 'process call create'
    - '/node:'
sel_child:
  ParentImage|endswith: '\\\\wmiprvse.exe'
  Image|endswith:
    - '\\\\powershell.exe'
    - '\\\\cmd.exe'
    - '\\\\rundll32.exe'
condition: sel_wmic or sel_child""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "wmic.exe" and ProcessCommandLine has_any ("process call create","/node:")) or (InitiatingProcessFileName =~ "wmiprvse.exe" and FileName in~ ("powershell.exe","cmd.exe","rundll32.exe"))
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| (ImageFileName="*\\\\wmic.exe" AND CommandLine=/(process\\s+call\\s+create|\\/node:)/i) OR (ParentBaseFileName="wmiprvse.exe" AND ImageFileName IN ("*\\\\powershell.exe","*\\\\cmd.exe","*\\\\rundll32.exe"))
| table([@timestamp,ComputerName,ParentBaseFileName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| (TgtProcName CONTAINS ANYCASE "wmic.exe" AND (TgtProcCmdLine CONTAINS ANYCASE "process call create" OR TgtProcCmdLine CONTAINS ANYCASE "/node:")) OR (SrcProcName CONTAINS ANYCASE "wmiprvse.exe" AND (TgtProcName CONTAINS ANYCASE "powershell" OR TgtProcName CONTAINS ANYCASE "cmd.exe"))
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1053.005": {
        "sigma": """sel:
  Image|endswith: '\\\\schtasks.exe'
  CommandLine|contains: '/create'
sel_path:
  CommandLine|contains:
    - '\\\\AppData\\\\'
    - '\\\\Temp\\\\'
    - '\\\\ProgramData\\\\'
    - '.ps1'
    - '.vbs'
    - '.bat'
condition: sel and sel_path""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
| where ProcessCommandLine has_any ("\\\\AppData\\\\","\\\\Temp\\\\","\\\\ProgramData\\\\",".ps1",".vbs",".bat","powershell","cmd.exe")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ImageFileName="*\\\\schtasks.exe"
| CommandLine=/\\/create/i
| CommandLine=/(\\\\AppData\\\\|\\\\Temp\\\\|\\.ps1|\\.vbs|\\.bat|powershell)/i
| table([@timestamp,ComputerName,UserName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcName CONTAINS ANYCASE "schtasks.exe"
| TgtProcCmdLine CONTAINS ANYCASE "/create"
| TgtProcCmdLine CONTAINS ANYCASE "\\\\AppData\\\\" OR TgtProcCmdLine CONTAINS ANYCASE ".ps1" OR TgtProcCmdLine CONTAINS ANYCASE ".vbs"
| columns endpoint.name, event.time, SrcProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1547.001": {
        "sigma": """sel:
  TargetObject|contains:
    - '\\\\CurrentVersion\\\\Run'
    - '\\\\CurrentVersion\\\\RunOnce'
  Details|contains:
    - '\\\\AppData\\\\'
    - '\\\\Temp\\\\'
    - 'powershell'
    - 'cmd.exe'
    - '.vbs'
    - '.ps1'
condition: sel""",
        "kql": """DeviceRegistryEvents
| where Timestamp > ago(7d)
| where RegistryKey has_any ("\\\\CurrentVersion\\\\Run","\\\\CurrentVersion\\\\RunOnce")
| where RegistryValueData has_any ("\\\\AppData\\\\","\\\\Temp\\\\","powershell","cmd.exe",".vbs",".ps1")
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName IN (AsepValueUpdate,RegGenericValueUpdate)
| RegObjectName=/(\\\\CurrentVersion\\\\Run)/i
| RegStringValue=/(\\\\AppData\\\\|\\\\Temp\\\\|powershell|cmd\\.exe|\\.vbs|\\.ps1)/i
| table([@timestamp,ComputerName,RegObjectName,RegValueName,RegStringValue])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Registry Value Modified" OR EventType = "Registry Value Created"
| RegistryKeyPath CONTAINS ANYCASE "\\\\CurrentVersion\\\\Run"
| RegistryValue CONTAINS ANYCASE "\\\\AppData\\\\" OR RegistryValue CONTAINS ANYCASE "powershell" OR RegistryValue CONTAINS ANYCASE ".vbs"
| columns endpoint.name, event.time, SrcProcName, RegistryKeyPath, RegistryValue
| sort -event.time | head 500""",
    },
    "T1055": {
        "sigma": """sel:
  ParentImage|endswith:
    - '\\\\cmd.exe'
    - '\\\\powershell.exe'
    - '\\\\mshta.exe'
    - '\\\\wscript.exe'
  Image|endswith:
    - '\\\\svchost.exe'
    - '\\\\dllhost.exe'
    - '\\\\notepad.exe'
    - '\\\\explorer.exe'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("cmd.exe","powershell.exe","mshta.exe","wscript.exe")
| where FileName in~ ("svchost.exe","dllhost.exe","notepad.exe","explorer.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ParentBaseFileName IN ("cmd.exe","powershell.exe","mshta.exe","wscript.exe")
| ImageFileName IN ("*\\\\svchost.exe","*\\\\dllhost.exe","*\\\\notepad.exe","*\\\\explorer.exe")
| table([@timestamp,ComputerName,ParentBaseFileName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation" OR EventType = "Cross Process"
| SrcProcName CONTAINS ANYCASE "cmd.exe" OR SrcProcName CONTAINS ANYCASE "powershell.exe" OR SrcProcName CONTAINS ANYCASE "mshta.exe"
| TgtProcName CONTAINS ANYCASE "svchost.exe" OR TgtProcName CONTAINS ANYCASE "dllhost.exe" OR TgtProcName CONTAINS ANYCASE "notepad.exe"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1218": {
        "sigma": """sel:
  Image|endswith:
    - '\\\\rundll32.exe'
    - '\\\\regsvr32.exe'
    - '\\\\mshta.exe'
    - '\\\\certutil.exe'
  CommandLine|contains:
    - 'http'
    - 'javascript:'
    - '-urlcache'
    - '-decode'
    - 'scrobj.dll'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("rundll32.exe","regsvr32.exe","mshta.exe","certutil.exe")
| where ProcessCommandLine has_any ("http","ftp","javascript:","-urlcache","-decode","scrobj.dll")
| project Timestamp, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ImageFileName IN ("*\\\\rundll32.exe","*\\\\regsvr32.exe","*\\\\mshta.exe","*\\\\certutil.exe")
| CommandLine=/(http|ftp|javascript:|urlcache|decode|scrobj\\.dll)/i
| table([@timestamp,ComputerName,ImageFileName,CommandLine,ParentBaseFileName])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcName CONTAINS ANYCASE "rundll32.exe" OR TgtProcName CONTAINS ANYCASE "regsvr32.exe" OR TgtProcName CONTAINS ANYCASE "mshta.exe" OR TgtProcName CONTAINS ANYCASE "certutil.exe"
| TgtProcCmdLine CONTAINS ANYCASE "http" OR TgtProcCmdLine CONTAINS ANYCASE "-urlcache" OR TgtProcCmdLine CONTAINS ANYCASE "-decode"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1562.001": {
        "sigma": """sel:
  CommandLine|contains:
    - 'Set-MpPreference'
    - 'DisableRealtimeMonitoring'
    - 'Add-MpPreference'
    - 'ExclusionPath'
    - 'sc stop WinDefend'
    - 'sc delete WinDefend'
    - 'wevtutil cl'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessCommandLine has_any ("Set-MpPreference","DisableRealtimeMonitoring","Add-MpPreference","ExclusionPath","sc stop WinDefend","sc delete WinDefend","wevtutil cl","auditpol /clear")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| CommandLine=/(Set-MpPreference|DisableRealtimeMonitoring|Add-MpPreference|ExclusionPath|sc\\s+(stop|delete)\\s+WinDefend|wevtutil\\s+cl)/i
| table([@timestamp,ComputerName,UserName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcCmdLine CONTAINS ANYCASE "Set-MpPreference" OR TgtProcCmdLine CONTAINS ANYCASE "DisableRealtimeMonitoring" OR TgtProcCmdLine CONTAINS ANYCASE "ExclusionPath" OR TgtProcCmdLine CONTAINS ANYCASE "sc stop WinDefend" OR TgtProcCmdLine CONTAINS ANYCASE "wevtutil cl"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1003.001": {
        "sigma": """sel_comsvcs:
  Image|endswith: '\\\\rundll32.exe'
  CommandLine|contains: 'comsvcs'
sel_procdump:
  Image|endswith: '\\\\procdump.exe'
  CommandLine|contains: 'lsass'
sel_cmdline:
  CommandLine|contains:
    - 'sekurlsa'
    - 'lsadump'
    - 'logonpasswords'
    - 'minidump'
condition: sel_comsvcs or sel_procdump or sel_cmdline""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "rundll32.exe" and ProcessCommandLine contains "comsvcs") or (FileName =~ "procdump.exe" and ProcessCommandLine contains "lsass") or ProcessCommandLine has_any ("sekurlsa","lsadump","logonpasswords","minidump")
| where InitiatingProcessFileName !in~ ("MsMpEng.exe","svchost.exe","csrss.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| (ImageFileName="*\\\\rundll32.exe" AND CommandLine=/comsvcs/i) OR (ImageFileName="*\\\\procdump.exe" AND CommandLine=/lsass/i) OR CommandLine=/sekurlsa|lsadump|logonpasswords|minidump/i
| NOT ImageFileName=/MsMpEng\\.exe|svchost\\.exe|csrss\\.exe/i
| table([@timestamp,ComputerName,UserName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation" OR EventType = "Open Remote Process Handle"
| (TgtProcName CONTAINS ANYCASE "rundll32" AND TgtProcCmdLine CONTAINS ANYCASE "comsvcs") OR (TgtProcName CONTAINS ANYCASE "procdump" AND TgtProcCmdLine CONTAINS ANYCASE "lsass") OR TgtProcCmdLine CONTAINS ANYCASE "sekurlsa" OR TgtProcCmdLine CONTAINS ANYCASE "lsadump"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1490": {
        "sigma": """sel:
  CommandLine|contains:
    - 'vssadmin delete shadows'
    - 'wmic shadowcopy delete'
    - 'bcdedit /set'
    - 'recoveryenabled no'
    - 'wbadmin delete catalog'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessCommandLine has_any ("vssadmin delete shadows","wmic shadowcopy delete","bcdedit /set","recoveryenabled no","wbadmin delete catalog")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| CommandLine=/(vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|bcdedit.*set|recoveryenabled\\s+no|wbadmin.*delete)/i
| table([@timestamp,ComputerName,UserName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcCmdLine CONTAINS ANYCASE "vssadmin delete shadows" OR TgtProcCmdLine CONTAINS ANYCASE "bcdedit" OR TgtProcCmdLine CONTAINS ANYCASE "recoveryenabled no" OR TgtProcCmdLine CONTAINS ANYCASE "wbadmin delete"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1486": {
        "sigma": """sel:
  CommandLine|contains:
    - 'vssadmin delete shadows'
    - 'wmic shadowcopy delete'
    - 'wbadmin delete'
    - 'bcdedit /set'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(1d)
| where ProcessCommandLine has_any ("vssadmin delete shadows","wmic shadowcopy delete","wbadmin delete","bcdedit /set","recoveryenabled no")
| project Timestamp, DeviceName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| CommandLine=/(vssadmin\\s+delete|wmic\\s+shadowcopy|bcdedit.*set|wbadmin\\s+delete)/i
| table([@timestamp,ComputerName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcCmdLine CONTAINS ANYCASE "vssadmin delete" OR TgtProcCmdLine CONTAINS ANYCASE "wmic shadowcopy delete" OR TgtProcCmdLine CONTAINS ANYCASE "bcdedit /set"
| columns endpoint.name, event.time, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1489": {
        "sigma": """sel:
  Image|endswith:
    - '\\\\sc.exe'
    - '\\\\net.exe'
  CommandLine|contains: 'stop'
sel_targets:
  CommandLine|contains:
    - 'vss'
    - 'sql'
    - 'backup'
    - 'exchange'
condition: sel and sel_targets""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("sc.exe","net.exe")
| where ProcessCommandLine contains "stop"
| where ProcessCommandLine has_any ("vss","sql","backup","exchange","sophos")
| project Timestamp, DeviceName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ImageFileName IN ("*\\\\sc.exe","*\\\\net.exe")
| CommandLine=/stop/i
| CommandLine=/(vss|sql|backup|exchange|sophos)/i
| table([@timestamp,ComputerName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcName CONTAINS ANYCASE "sc.exe" OR TgtProcName CONTAINS ANYCASE "net.exe"
| TgtProcCmdLine CONTAINS ANYCASE "stop"
| TgtProcCmdLine CONTAINS ANYCASE "vss" OR TgtProcCmdLine CONTAINS ANYCASE "sql" OR TgtProcCmdLine CONTAINS ANYCASE "backup"
| columns endpoint.name, event.time, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1566.001": {
        "sigma": """sel:
  ParentImage|endswith:
    - '\\\\winword.exe'
    - '\\\\excel.exe'
    - '\\\\powerpnt.exe'
    - '\\\\outlook.exe'
  Image|endswith:
    - '\\\\powershell.exe'
    - '\\\\cmd.exe'
    - '\\\\wscript.exe'
    - '\\\\mshta.exe'
    - '\\\\rundll32.exe'
    - '\\\\certutil.exe'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("winword.exe","excel.exe","powerpnt.exe","outlook.exe")
| where FileName in~ ("powershell.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","certutil.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ParentBaseFileName IN ("winword.exe","excel.exe","powerpnt.exe","outlook.exe")
| ImageFileName IN ("*\\\\powershell.exe","*\\\\cmd.exe","*\\\\wscript.exe","*\\\\mshta.exe","*\\\\rundll32.exe")
| table([@timestamp,ComputerName,ParentBaseFileName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| SrcProcName CONTAINS ANYCASE "winword" OR SrcProcName CONTAINS ANYCASE "excel" OR SrcProcName CONTAINS ANYCASE "outlook"
| TgtProcName CONTAINS ANYCASE "powershell" OR TgtProcName CONTAINS ANYCASE "cmd.exe" OR TgtProcName CONTAINS ANYCASE "wscript" OR TgtProcName CONTAINS ANYCASE "mshta"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1021.002": {
        "sigma": """sel:
  Image|endswith:
    - '\\\\net.exe'
    - '\\\\net1.exe'
  CommandLine|contains:
    - 'c$'
    - 'admin$'
    - 'ipc$'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("net.exe","net1.exe")
| where ProcessCommandLine has_any ("c$","admin$","ipc$")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ImageFileName IN ("*\\\\net.exe","*\\\\net1.exe")
| CommandLine=/(c\\$|admin\\$|ipc\\$)/i
| table([@timestamp,ComputerName,UserName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcName CONTAINS ANYCASE "net.exe" OR TgtProcName CONTAINS ANYCASE "net1.exe"
| TgtProcCmdLine CONTAINS ANYCASE "c$" OR TgtProcCmdLine CONTAINS ANYCASE "admin$"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1105": {
        "sigma": """sel_cert:
  Image|endswith: '\\\\certutil.exe'
  CommandLine|contains:
    - '-urlcache'
    - '-split'
sel_bits:
  Image|endswith: '\\\\bitsadmin.exe'
  CommandLine|contains: '/transfer'
condition: sel_cert or sel_bits""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "certutil.exe" and ProcessCommandLine has_any ("-urlcache","-split")) or (FileName =~ "bitsadmin.exe" and ProcessCommandLine contains "/transfer")
| project Timestamp, DeviceName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| (ImageFileName="*\\\\certutil.exe" AND CommandLine=/(urlcache|split)/i) OR (ImageFileName="*\\\\bitsadmin.exe" AND CommandLine=/transfer/i)
| table([@timestamp,ComputerName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| (TgtProcName CONTAINS ANYCASE "certutil" AND (TgtProcCmdLine CONTAINS ANYCASE "-urlcache" OR TgtProcCmdLine CONTAINS ANYCASE "-split")) OR (TgtProcName CONTAINS ANYCASE "bitsadmin" AND TgtProcCmdLine CONTAINS ANYCASE "/transfer")
| columns endpoint.name, event.time, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1082": {
        "sigma": """sel:
  Image|endswith:
    - '\\\\systeminfo.exe'
    - '\\\\hostname.exe'
    - '\\\\whoami.exe'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("systeminfo.exe","hostname.exe","whoami.exe")
| project Timestamp, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ImageFileName IN ("*\\\\systeminfo.exe","*\\\\hostname.exe","*\\\\whoami.exe")
| table([@timestamp,ComputerName,ImageFileName,CommandLine,ParentBaseFileName])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcName CONTAINS ANYCASE "systeminfo.exe" OR TgtProcName CONTAINS ANYCASE "hostname.exe" OR TgtProcName CONTAINS ANYCASE "whoami.exe"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1018": {
        "sigma": """sel:
  Image|endswith:
    - '\\\\net.exe'
    - '\\\\nltest.exe'
  CommandLine|contains:
    - 'view'
    - '/domain_trusts'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "net.exe" and ProcessCommandLine contains "view") or (FileName =~ "nltest.exe" and ProcessCommandLine contains "/domain_trusts")
| project Timestamp, DeviceName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| (ImageFileName="*\\\\net.exe" AND CommandLine=/view/i) OR (ImageFileName="*\\\\nltest.exe" AND CommandLine=/domain_trusts/i)
| table([@timestamp,ComputerName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| (TgtProcName CONTAINS ANYCASE "net.exe" AND TgtProcCmdLine CONTAINS ANYCASE "view") OR (TgtProcName CONTAINS ANYCASE "nltest" AND TgtProcCmdLine CONTAINS ANYCASE "domain_trusts")
| columns endpoint.name, event.time, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1016": {
        "sigma": """sel:
  Image|endswith:
    - '\\\\ipconfig.exe'
    - '\\\\netstat.exe'
    - '\\\\route.exe'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("ipconfig.exe","netstat.exe","route.exe")
| project Timestamp, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ImageFileName IN ("*\\\\ipconfig.exe","*\\\\netstat.exe","*\\\\route.exe")
| table([@timestamp,ComputerName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcName CONTAINS ANYCASE "ipconfig.exe" OR TgtProcName CONTAINS ANYCASE "netstat.exe" OR TgtProcName CONTAINS ANYCASE "route.exe"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1543.003": {
        "sigma": """sel:
  Image|endswith: '\\\\sc.exe'
  CommandLine|contains: 'create'
sel_path:
  CommandLine|contains:
    - '\\\\AppData\\\\'
    - '\\\\Temp\\\\'
    - 'powershell'
    - '.ps1'
condition: sel and sel_path""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "sc.exe"
| where ProcessCommandLine contains "create"
| where ProcessCommandLine has_any ("\\\\AppData\\\\","\\\\Temp\\\\","powershell",".ps1")
| project Timestamp, DeviceName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ImageFileName="*\\\\sc.exe"
| CommandLine=/create/i
| CommandLine=/(\\\\AppData\\\\|\\\\Temp\\\\|powershell|\\.ps1)/i
| table([@timestamp,ComputerName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcName CONTAINS ANYCASE "sc.exe"
| TgtProcCmdLine CONTAINS ANYCASE "create"
| TgtProcCmdLine CONTAINS ANYCASE "\\\\AppData\\\\" OR TgtProcCmdLine CONTAINS ANYCASE "powershell"
| columns endpoint.name, event.time, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1136": {
        "sigma": """sel:
  Image|endswith:
    - '\\\\net.exe'
    - '\\\\net1.exe'
  CommandLine|contains:
    - '/add'
    - 'localgroup'
    - 'administrators'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("net.exe","net1.exe")
| where ProcessCommandLine has_any ("/add","localgroup","administrators")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ImageFileName IN ("*\\\\net.exe","*\\\\net1.exe")
| CommandLine=/(user.*\\/add|localgroup.*administrators)/i
| table([@timestamp,ComputerName,UserName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| TgtProcName CONTAINS ANYCASE "net.exe" OR TgtProcName CONTAINS ANYCASE "net1.exe"
| TgtProcCmdLine CONTAINS ANYCASE "user" AND TgtProcCmdLine CONTAINS ANYCASE "/add"
| columns endpoint.name, event.time, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1190": {
        "sigma": """sel:
  ParentImage|endswith:
    - '\\\\w3wp.exe'
    - '\\\\httpd.exe'
    - '\\\\tomcat.exe'
    - '\\\\nginx.exe'
  Image|endswith:
    - '\\\\powershell.exe'
    - '\\\\cmd.exe'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("w3wp.exe","httpd.exe","tomcat.exe","nginx.exe")
| where FileName in~ ("powershell.exe","cmd.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ParentBaseFileName IN ("w3wp.exe","httpd.exe","tomcat.exe")
| ImageFileName IN ("*\\\\powershell.exe","*\\\\cmd.exe")
| table([@timestamp,ComputerName,ParentBaseFileName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| SrcProcName CONTAINS ANYCASE "w3wp.exe" OR SrcProcName CONTAINS ANYCASE "httpd" OR SrcProcName CONTAINS ANYCASE "tomcat"
| TgtProcName CONTAINS ANYCASE "powershell" OR TgtProcName CONTAINS ANYCASE "cmd.exe"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1548.002": {
        "sigma": """sel:
  ParentImage|endswith:
    - '\\\\fodhelper.exe'
    - '\\\\eventvwr.exe'
    - '\\\\sdclt.exe'
  Image|endswith:
    - '\\\\powershell.exe'
    - '\\\\cmd.exe'
condition: sel""",
        "kql": """DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("fodhelper.exe","eventvwr.exe","sdclt.exe")
| where FileName in~ ("powershell.exe","cmd.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc""",
        "crowdstrike": """#event_simpleName=ProcessRollup2
| ParentBaseFileName IN ("fodhelper.exe","eventvwr.exe","sdclt.exe")
| ImageFileName IN ("*\\\\powershell.exe","*\\\\cmd.exe")
| table([@timestamp,ComputerName,ParentBaseFileName,ImageFileName,CommandLine])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "Process Creation"
| SrcProcName CONTAINS ANYCASE "fodhelper" OR SrcProcName CONTAINS ANYCASE "eventvwr" OR SrcProcName CONTAINS ANYCASE "sdclt"
| TgtProcName CONTAINS ANYCASE "powershell" OR TgtProcName CONTAINS ANYCASE "cmd.exe"
| columns endpoint.name, event.time, SrcProcName, TgtProcName, TgtProcCmdLine
| sort -event.time | head 500""",
    },
    "T1041": {
        "sigma": """sel:
  Initiated: 'true'
  Image|endswith:
    - '\\\\powershell.exe'
    - '\\\\cmd.exe'
    - '\\\\rundll32.exe'
condition: sel""",
        "kql": """DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("powershell.exe","cmd.exe","rundll32.exe")
| where RemotePort in (80,443)
| summarize TotalBytes = sum(SentBytes) by DeviceName, InitiatingProcessFileName, RemoteUrl
| where TotalBytes > 10000000
| sort by TotalBytes desc""",
        "crowdstrike": """#event_simpleName=NetworkConnectIP4
| RemotePort IN (80,443)
| table([@timestamp,ComputerName,RemoteAddressIP4,RemotePort,BytesSent])
| sort(@timestamp,order=desc)""",
        "sentinelone": """EventType = "IP Connect"
| NetDestinationPort IN (80,443)
| SrcProcName CONTAINS ANYCASE "powershell" OR SrcProcName CONTAINS ANYCASE "cmd.exe"
| columns endpoint.name, event.time, SrcProcName, NetDestinationIp, NetDestinationPort
| sort -event.time | head 500""",
    },
}

PLATFORM_MAP = {
    "sigma": "sigma",
    "kql": "kql",
    "mde": "kql",
    "crowdstrike": "crowdstrike",
    "cs": "crowdstrike",
    "sentinelone": "sentinelone",
    "s1": "sentinelone",
}


def get_behavioral_queries(ttps, platform):
    """Get behavioral anchor queries for detected TTPs."""
    plat_key = PLATFORM_MAP.get(platform.lower(), platform.lower())
    results = []
    seen = set()
    for ttp in ttps:
        tid = ttp if isinstance(ttp, str) else ttp[0]
        for prefix, anchor in BEHAVIORAL_ANCHORS.items():
            if tid.startswith(prefix) and prefix not in seen:
                if plat_key in anchor:
                    results.append({
                        "technique_id": prefix,
                        "platform": plat_key,
                        "query": anchor[plat_key],
                    })
                    seen.add(prefix)
    return results


def get_all_queries_for_ttps(ttps):
    """Get all platform queries for a list of TTPs."""
    all_queries = []
    seen = set()
    for ttp in ttps:
        tid = ttp if isinstance(ttp, str) else ttp[0]
        for prefix, anchor in BEHAVIORAL_ANCHORS.items():
            if tid.startswith(prefix) and prefix not in seen:
                seen.add(prefix)
                for platform, query in anchor.items():
                    all_queries.append({
                        "technique_id": prefix,
                        "platform": platform,
                        "query": query,
                    })
    return all_queries

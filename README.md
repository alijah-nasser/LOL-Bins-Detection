# LOL-Bins-Detection
KQL Detection Query for LOL-Bins


This KQL query is to explore DeviceProcessEvents in Microsoft Defender with Living off the land executable binaries.

In this query, we are looking for any native executable binary processes on the machine 
such as rundll32.exe or certutil.exe that could be exploited. 
We are projecting values such as executable paths to understand where the binary is running from; 
SHA-256 hash, and other algorithms to understand what exact file was executed, as it gives a unique fingerprint from the 
file's contents; PARENT COMMAND LINE: to understand what caused the .exe to run [InitiatingProcessCommandLine];
and FILE SIGNATURE INFORMATION: to find out who published the .exe by digital signature. 

\\\\\LOL-Bin KQL Query\\\\\

DeviceProcessEvents
| where FileName in~ (
   "certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe",
   "rundll32.exe", "wmic.exe", "msbuild.exe", "installutil.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessSHA1, InitiatingProcessMD5,
   FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessSHA256, InitiatingProcessId, ProcessCreationTime
| sort by Timestamp desc

\\\\\LOL-Bin Process including Signature Details\\\\\

There is also a more comprehensive query to inspect LOL-Bin Process including Signature Details

DeviceProcessEvents
| where FileName in~ (
   "certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe",
   "rundll32.exe", "wmic.exe", "msbuild.exe", "installutil.exe"
)
| project
   Timestamp,
   DeviceName,
   AccountName,
   FileName,
   FolderPath,
   SHA1,
   SHA256,
   ProcessCommandLine,
   ProcessId,
   InitiatingProcessFileName,
   InitiatingProcessCommandLine,
   InitiatingProcessSignatureStatus,
   InitiatingProcessSignerType
| sort by Timestamp desc



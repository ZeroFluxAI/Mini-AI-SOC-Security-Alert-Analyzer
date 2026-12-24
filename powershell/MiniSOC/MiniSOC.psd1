@{
 RootModule='MiniSOC.psm1'
 ModuleVersion='0.1.0'
 GUID='bc6b24dd-3b47-4c0d-8c89-52a8e8a56d82'
 Author='ZeroFluxAI'
 CompanyName='ZeroFluxAI'
 Description='Safe PowerShell bridge to allowlisted Mini SOC tools on Kali Linux.'
 PowerShellVersion='5.1'
 FunctionsToExport=@('Invoke-MiniSOCKali','Get-MiniSOCKaliToolStatus','Open-MiniSOCKali')
 CmdletsToExport=@()
 VariablesToExport=@()
 AliasesToExport=@()
}

param([Parameter(Mandatory=$true)] [String]$version)

# Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope LocalMachine

$netFrameworkVersion = "net11.0"
$publishTrimmed = $True
$versionDots = $version.Replace('_', '.')

Remove-Item ./package -Recurse -ErrorAction Ignore
mkdir ./package

# Convenience function to exit out if last command fail
function CheckFail
{
	#if (-Not ($?))
	if ($LASTEXITCODE -ne 0)
	{
		echo "Fatal error: $LASTEXITCODE"
		exit -1
	}
}

# Signs in this process with the smart card pin. Microsoft signtool.exe has no pin argument and Windows caches the pin per process.
function CodeSignFileWithPin($fullPath)
{
	if ($null -eq $script:signCertificate)
	{
		$certificate = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -ieq $env:IPBAN_SIGN_THUMBPRINT } | Select-Object -First 1
		if ($null -eq $certificate)
		{
			throw "Certificate with thumbprint '$env:IPBAN_SIGN_THUMBPRINT' is not in the certificate store"
		}
		$key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($certificate)
		if ($null -eq $key)
		{
			$key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
		}
		if ($null -eq $key -or $null -eq $key.Key)
		{
			throw "Certificate with thumbprint '$env:IPBAN_SIGN_THUMBPRINT' has no smart card private key"
		}

		$pinBytes = [System.Text.Encoding]::Unicode.GetBytes($env:IPBAN_SIGN_PIN + [char]0)
		$pinProperty = New-Object System.Security.Cryptography.CngProperty('SmartCardPin', $pinBytes, [System.Security.Cryptography.CngPropertyOptions]::None)
		$key.Key.SetProperty($pinProperty)
		$script:signCertificate = $certificate
	}

	$result = Set-AuthenticodeSignature -FilePath $fullPath -Certificate $script:signCertificate -HashAlgorithm SHA256 -TimestampServer $env:IPBAN_SIGN_URL -IncludeChain NotRoot
	if ($result.Status -ne 'Valid')
	{
		throw "Code sign failed for '$fullPath': $($result.Status) $($result.StatusMessage)"
	}
}

# Set IPBAN_SIGN_PIN to sign without a pin prompt.
# Stops at the first failure and does not retry, three wrong pins in a row lock the smart card.
function CodeSign($folder)
{
	$ErrorActionPreference = "Stop"
	echo "Code signing $folder"
	$signTool = $env:IPBAN_SIGN_TOOL
	$hasPin = -not [string]::IsNullOrWhiteSpace($env:IPBAN_SIGN_PIN)

	# only MGTEK scsigntool.exe has a -pin argument
	$signToolTakesPin = ([System.IO.Path]::GetFileNameWithoutExtension($signTool) -ieq 'scsigntool')
	$pinArguments = @()
	if ($hasPin -and $signToolTakesPin)
	{
		$pinArguments = @('-pin', $env:IPBAN_SIGN_PIN)
	}

	foreach ($file in (Get-ChildItem $folder/* -r -inc *.exe,*.dll))
	{
		$fullPath = $file.FullName
		if ($hasPin -and -not $signToolTakesPin)
		{
			CodeSignFileWithPin $fullPath
		}
		else
		{
			& $signTool @pinArguments sign /fd SHA256 /tr $env:IPBAN_SIGN_URL /td SHA256 /sha1 $env:IPBAN_SIGN_THUMBPRINT $fullPath; CheckFail
		}
	}
}

& taskkill /im dotnet.exe /F

# IPBan Linux x64
& dotnet restore -r linux-x64; CheckFail
& dotnet clean -c Release; CheckFail
& dotnet publish IPBan.csproj --self-contained -f $netFrameworkVersion -o package/linux-x64 -c Release -r linux-x64 /p:DebuggerSupport=false /p:CopyOutputSymbolsToPublishDirectory=false /p:Version=$versionDots /p:AssemblyVersion=$versionDots /p:FileVersion=$versionDots /p:PublishTrimmed=$publishTrimmed /p:PublishSingleFile=true /p:IncludeNativeLibrariesForSelfExtract=true /p:PublishReadyToRun=false; CheckFail

# IPBan Arm Linux-arm
& dotnet restore -r linux-arm; CheckFail
& dotnet clean -c Release; CheckFail
& dotnet publish IPBan.csproj --self-contained -f $netFrameworkVersion -o package/linux-arm -c Release -r linux-arm /p:Version=$versionDots /p:AssemblyVersion=$versionDots /p:FileVersion=$versionDots /p:PublishTrimmed=$publishTrimmed /p:PublishSingleFile=true /p:IncludeNativeLibrariesForSelfExtract=true /p:PublishReadyToRun=false; CheckFail

# IPBan Arm Linux-arm64
& dotnet restore -r linux-arm64; CheckFail
& dotnet clean -c Release; CheckFail
& dotnet publish IPBan.csproj --self-contained -f $netFrameworkVersion -o package/linux-arm64 -c Release -r linux-arm64 /p:Version=$versionDots /p:AssemblyVersion=$versionDots /p:FileVersion=$versionDots /p:PublishTrimmed=$publishTrimmed /p:PublishSingleFile=true /p:IncludeNativeLibrariesForSelfExtract=true /p:PublishReadyToRun=false; CheckFail

# IPBan Windows x64
& dotnet restore -r win-x64; CheckFail
& dotnet clean -c Release; CheckFail
& dotnet publish IPBan.csproj --self-contained -f $netFrameworkVersion -o package/win-x64 -c Release -r win-x64 /p:DebuggerSupport=false /p:CopyOutputSymbolsToPublishDirectory=false /p:Version=$versionDots /p:AssemblyVersion=$versionDots /p:FileVersion=$versionDots /p:PublishTrimmed=$publishTrimmed /p:PublishSingleFile=true /p:IncludeNativeLibrariesForSelfExtract=true /p:PublishReadyToRun=false; CheckFail
CodeSign package/win-x64

# IPBan Windows x86
& dotnet restore -r win-x86; CheckFail
& dotnet clean -c Release; CheckFail
& dotnet publish IPBan.csproj --self-contained -f $netFrameworkVersion -o package/win-x86 -c Release -r win-x86 /p:Version=$versionDots /p:AssemblyVersion=$versionDots /p:FileVersion=$versionDots /p:PublishTrimmed=$publishTrimmed /p:PublishSingleFile=true /p:IncludeNativeLibrariesForSelfExtract=true /p:PublishReadyToRun=false; CheckFail
CodeSign package/win-x86

Compress-Archive -Path ./package/linux-x64/* -DestinationPath ./package/IPBan-Linux-x64_$version.zip; CheckFail
Compress-Archive -Path ./package/linux-arm/* -DestinationPath ./package/IPBan-Linux-Arm_$version.zip; CheckFail
Compress-Archive -Path ./package/linux-arm64/* -DestinationPath ./package/IPBan-Linux-Arm64_$version.zip; CheckFail
Compress-Archive -Path ./package/win-x64/* -DestinationPath ./package/IPBan-Windows-x64_$version.zip; CheckFail
Compress-Archive -Path ./package/win-x86/* -DestinationPath ./package/IPBan-Windows-x86_$version.zip; CheckFail

& taskkill /im dotnet.exe /F
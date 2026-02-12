function Send2Linux {
    <#
    .SYNOPSIS
        Universal File Transfer Tool for Hardened Windows Environments
    .DESCRIPTION
        Supports SSH key authentication (with optional passphrase), password authentication,
        batch transfers, and works with native Windows OpenSSH or PuTTY tools.
        Designed for cybersecurity professionals working in restricted environments.
    #>
    
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    # Add P/Invoke for window management to bring password window to front
    Add-Type @"
    using System;
    using System.Runtime.InteropServices;
    public class WindowHelper {
        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetForegroundWindow(IntPtr hWnd);
        
        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
        
        [DllImport("user32.dll")]
        public static extern IntPtr GetForegroundWindow();
        
        public const int SW_RESTORE = 9;
        public const int SW_SHOW = 5;
    }
"@

    # --- 1. DATA LOADING & STATE ---
    $script:SSHHosts = @()
    $script:PuTTYHosts = @()
    $script:CurrentProcess = $null
    $script:CancelFlag = $false

    function Load-Hosts {
        # Load SSH config hosts
        if (Test-Path "$HOME\.ssh\config") {
            $lines = Select-String -Path "$HOME\.ssh\config" -Pattern "^\s*Host\s+(.*)" -ErrorAction SilentlyContinue
            foreach ($m in $lines) {
                $aliases = $m.Matches.Groups[1].Value -split '\s+'
                foreach ($a in $aliases) { 
                    if ($a -notmatch "[\*\?!]" -and $a -ne "") { 
                        $script:SSHHosts += $a 
                    } 
                }
            }
        }
        
        # Load PuTTY saved sessions
        $reg = "HKCU:\Software\SimonTatham\PuTTY\Sessions"
        if (Test-Path $reg) {
            Get-ChildItem $reg -ErrorAction SilentlyContinue | ForEach-Object { 
                $script:PuTTYHosts += [Uri]::UnescapeDataString($_.PSChildName) 
            }
        }
        
        $script:SSHHosts = $script:SSHHosts | Sort-Object | Select-Object -Unique
        $script:PuTTYHosts = $script:PuTTYHosts | Sort-Object | Select-Object -Unique
    }
    Load-Hosts

    # Global State
    $script:SelectedPath = $null
    $script:Recursive = $false
    $script:BatchSelections = @{}  # Preserve batch selections across filter changes

    # --- 2. GUI SETUP ---
    $Form = New-Object System.Windows.Forms.Form
    $Form.Text = "Send2Linux - Universal Transfer Tool"
    $Form.Size = New-Object System.Drawing.Size(500, 900)
    $Form.StartPosition = "CenterScreen"
    $Form.FormBorderStyle = "FixedDialog"
    $Form.MaximizeBox = $false
    $Form.AllowDrop = $true 

    # --- SECTION: TOOL & AUTHENTICATION ---
    $GrpTool = New-Object System.Windows.Forms.GroupBox
    $GrpTool.Text = "1. Transfer Tool & Authentication"
    $GrpTool.Location = "15, 10"
    $GrpTool.Size = "460, 150"
    $Form.Controls.Add($GrpTool)
    
    $LblTool = New-Object System.Windows.Forms.Label
    $LblTool.Text = "Tool:"
    $LblTool.Location = "15, 25"
    $LblTool.AutoSize = $true
    $GrpTool.Controls.Add($LblTool)

    $CmbTool = New-Object System.Windows.Forms.ComboBox
    $CmbTool.Location = "60, 22"
    $CmbTool.Width = 120
    $CmbTool.DropDownStyle = "DropDownList"
    $GrpTool.Controls.Add($CmbTool)

    $LblAuthMode = New-Object System.Windows.Forms.Label
    $LblAuthMode.Text = "Auth:"
    $LblAuthMode.Location = "200, 25"
    $LblAuthMode.AutoSize = $true
    $GrpTool.Controls.Add($LblAuthMode)

    $CmbAuthMode = New-Object System.Windows.Forms.ComboBox
    $CmbAuthMode.Location = "245, 22"
    $CmbAuthMode.Width = 190
    $CmbAuthMode.DropDownStyle = "DropDownList"
    $CmbAuthMode.Items.AddRange(@(
        "Auto (try key, then password)",
        "SSH Key (no passphrase)",
        "SSH Key (with passphrase)",
        "Password",
        "PuTTY Pageant"
    ))
    $CmbAuthMode.SelectedIndex = 0
    $GrpTool.Controls.Add($CmbAuthMode)

    # SSH Key Selection
    $LblKeyPath = New-Object System.Windows.Forms.Label
    $LblKeyPath.Text = "SSH Key:"
    $LblKeyPath.Location = "15, 55"
    $LblKeyPath.AutoSize = $true
    $GrpTool.Controls.Add($LblKeyPath)

    $TxtKeyPath = New-Object System.Windows.Forms.TextBox
    $TxtKeyPath.Location = "80, 52"
    $TxtKeyPath.Width = 290
    $TxtKeyPath.Text = "$HOME\.ssh\id_rsa"
    $GrpTool.Controls.Add($TxtKeyPath)

    $BtnBrowseKey = New-Object System.Windows.Forms.Button
    $BtnBrowseKey.Text = "..."
    $BtnBrowseKey.Location = "375, 51"
    $BtnBrowseKey.Width = 60
    $BtnBrowseKey.Height = 23
    $GrpTool.Controls.Add($BtnBrowseKey)

    # Additional Options
    $ChkStrictHostKey = New-Object System.Windows.Forms.CheckBox
    $ChkStrictHostKey.Text = "Disable StrictHostKeyChecking (for new hosts)"
    $ChkStrictHostKey.Location = "15, 85"
    $ChkStrictHostKey.AutoSize = $true
    $GrpTool.Controls.Add($ChkStrictHostKey)

    $ChkVerbose = New-Object System.Windows.Forms.CheckBox
    $ChkVerbose.Text = "Verbose output (debugging)"
    $ChkVerbose.Location = "15, 110"
    $ChkVerbose.AutoSize = $true
    $GrpTool.Controls.Add($ChkVerbose)

    # --- SECTION: SERVER ---
    $GrpServer = New-Object System.Windows.Forms.GroupBox
    $GrpServer.Text = "2. Select Server(s)"
    $GrpServer.Location = "15, 170"
    $GrpServer.Size = "460, 230"
    $Form.Controls.Add($GrpServer)
    
    $LblSearch = New-Object System.Windows.Forms.Label
    $LblSearch.Text = "Search:"
    $LblSearch.Location = "15, 25"
    $LblSearch.AutoSize = $true
    $GrpServer.Controls.Add($LblSearch)
    
    $TxtSearch = New-Object System.Windows.Forms.TextBox
    $TxtSearch.Location = "70, 22"
    $TxtSearch.Width = 200
    $GrpServer.Controls.Add($TxtSearch)
    
    $ChkBatch = New-Object System.Windows.Forms.CheckBox
    $ChkBatch.Text = "Batch Mode"
    $ChkBatch.Location = "290, 22"
    $ChkBatch.AutoSize = $true
    $GrpServer.Controls.Add($ChkBatch)

    $ListSingle = New-Object System.Windows.Forms.ListBox
    $ListSingle.Location = "15, 50"
    $ListSingle.Width = 430
    $ListSingle.Height = 120
    $GrpServer.Controls.Add($ListSingle)
    
    $ListBatch = New-Object System.Windows.Forms.CheckedListBox
    $ListBatch.Location = "15, 50"
    $ListBatch.Width = 430
    $ListBatch.Height = 120
    $ListBatch.Visible = $false
    $ListBatch.CheckOnClick = $true
    $GrpServer.Controls.Add($ListBatch)

    $LblDest = New-Object System.Windows.Forms.Label
    $LblDest.Text = "Dest Path:"
    $LblDest.Location = "15, 185"
    $LblDest.AutoSize = $true
    $GrpServer.Controls.Add($LblDest)
    
    $TxtDest = New-Object System.Windows.Forms.TextBox
    $TxtDest.Location = "85, 182"
    $TxtDest.Width = 360
    $TxtDest.Text = "/tmp/"
    $GrpServer.Controls.Add($TxtDest)

    # --- SECTION: SOURCE ---
    $GrpSource = New-Object System.Windows.Forms.GroupBox
    $GrpSource.Text = "3. Select File(s) or Folder(s)"
    $GrpSource.Location = "15, 410"
    $GrpSource.Size = "460, 130"
    $Form.Controls.Add($GrpSource)

    $TxtSource = New-Object System.Windows.Forms.TextBox
    $TxtSource.Location = "15, 30"
    $TxtSource.Width = 430
    $TxtSource.ReadOnly = $true
    $TxtSource.Text = "(None selected - Drag & Drop here or browse)"
    $GrpSource.Controls.Add($TxtSource)
    
    $BtnBrowseFile = New-Object System.Windows.Forms.Button
    $BtnBrowseFile.Text = "Browse File(s)..."
    $BtnBrowseFile.Location = "15, 60"
    $BtnBrowseFile.Width = 210
    $BtnBrowseFile.Height = 30
    $GrpSource.Controls.Add($BtnBrowseFile)
    
    $BtnBrowseFolder = New-Object System.Windows.Forms.Button
    $BtnBrowseFolder.Text = "Browse Folder..."
    $BtnBrowseFolder.Location = "235, 60"
    $BtnBrowseFolder.Width = 210
    $BtnBrowseFolder.Height = 30
    $GrpSource.Controls.Add($BtnBrowseFolder)
    
    $LblHint = New-Object System.Windows.Forms.Label
    $LblHint.Text = "Tip: Drag & Drop files/folders directly onto this window"
    $LblHint.ForeColor = "Gray"
    $LblHint.Location = "15, 100"
    $LblHint.AutoSize = $true
    $GrpSource.Controls.Add($LblHint)

    # --- SECTION: ACTION ---
    $BtnSend = New-Object System.Windows.Forms.Button
    $BtnSend.Text = "START TRANSFER"
    $BtnSend.Location = "15, 555"
    $BtnSend.Width = 350
    $BtnSend.Height = 50
    $BtnSend.BackColor = "LightGreen"
    $BtnSend.Font = New-Object System.Drawing.Font("Arial", 12, [System.Drawing.FontStyle]::Bold)
    $Form.Controls.Add($BtnSend)

    $BtnCancel = New-Object System.Windows.Forms.Button
    $BtnCancel.Text = "CANCEL"
    $BtnCancel.Location = "370, 555"
    $BtnCancel.Width = 105
    $BtnCancel.Height = 50
    $BtnCancel.BackColor = "Salmon"
    $BtnCancel.Enabled = $false
    $Form.Controls.Add($BtnCancel)

    $ProgressBar = New-Object System.Windows.Forms.ProgressBar
    $ProgressBar.Location = "15, 615"
    $ProgressBar.Width = 460
    $ProgressBar.Height = 20
    $ProgressBar.Style = "Marquee"
    $ProgressBar.MarqueeAnimationSpeed = 0
    $Form.Controls.Add($ProgressBar)

    # --- LOG ---
    $TxtLog = New-Object System.Windows.Forms.RichTextBox
    $TxtLog.Location = "15, 645"
    $TxtLog.Width = 460
    $TxtLog.Height = 180
    $TxtLog.ReadOnly = $true
    $TxtLog.BackColor = "Black"
    $TxtLog.ForeColor = "White"
    $TxtLog.Font = "Consolas, 9pt"
    $TxtLog.Text = "Ready. Supports: SSH keys (with/without passphrase), passwords, batch transfers.`n"
    $Form.Controls.Add($TxtLog)

    # --- 3. HELPER FUNCTIONS ---
    
    $Log = { 
        param($msg, $color="White") 
        $TxtLog.SelectionStart = $TxtLog.TextLength
        $TxtLog.SelectionLength = 0
        $TxtLog.SelectionColor = [System.Drawing.Color]::FromName($color)
        $TxtLog.AppendText("$msg`n")
        $TxtLog.ScrollToCaret()
    }

    function Quote-Arg ($arg) {
        # Handle edge cases: spaces, special chars, quotes, unicode
        # For Windows command line, we need to escape quotes and wrap in quotes
        if ($null -eq $arg -or $arg -eq "") {
            return '""'
        }
        
        # Replace any existing quotes with escaped quotes
        $escaped = $arg.Replace('"', '`"')
        
        # Always quote to handle spaces and special characters
        return "`"$escaped`""
    }
    
    function Sanitize-Path ($path) {
        # Validate and normalize paths to prevent injection and handle edge cases
        if ($null -eq $path -or $path -eq "") {
            throw "Path cannot be empty"
        }
        
        # Check for null bytes (potential injection)
        if ($path.Contains([char]0)) {
            throw "Path contains invalid null character"
        }
        
        # Resolve to absolute path to handle relative paths and validate existence
        try {
            $resolvedPath = Resolve-Path -LiteralPath $path -ErrorAction Stop
            return $resolvedPath.Path
        } catch {
            # If path doesn't exist, still validate it's not obviously malicious
            if ($path -match '[\x00-\x1F]' -or $path.Length -gt 32767) {
                throw "Path contains invalid characters or is too long"
            }
            return $path
        }
    }

    $SetSource = { 
        param($path)
        $script:SelectedPath = $null
        $script:Recursive = $false
        
        try {
            if ($path -is [array]) {
                # Validate all paths
                $validPaths = @()
                foreach ($p in $path) {
                    try {
                        $sanitized = Sanitize-Path $p
                        $validPaths += $sanitized
                        
                        if ((Get-Item -LiteralPath $sanitized -ErrorAction Stop) -is [System.IO.DirectoryInfo]) {
                            $script:Recursive = $true
                        }
                    } catch {
                        & $Log "Warning: Skipping invalid path: $p - $_" "Orange"
                    }
                }
                
                if ($validPaths.Count -eq 0) {
                    throw "No valid paths selected"
                }
                
                $script:SelectedPath = $validPaths
                if ($validPaths.Count -eq 1) {
                    $TxtSource.Text = $validPaths[0]
                } else {
                    # Show first few paths with ellipsis if many
                    if ($validPaths.Count -le 3) {
                        $TxtSource.Text = $validPaths -join "; "
                    } else {
                        $preview = ($validPaths | Select-Object -First 3) -join "; "
                        $TxtSource.Text = "$($validPaths.Count) items: $preview..."
                    }
                }
            } else { 
                $sanitized = Sanitize-Path $path
                $script:SelectedPath = $sanitized
                $TxtSource.Text = $sanitized
                
                if ((Get-Item -LiteralPath $sanitized -ErrorAction Stop) -is [System.IO.DirectoryInfo]) {
                    $script:Recursive = $true
                }
            }
        } catch {
            & $Log "Error validating path: $_" "Red"
            $script:SelectedPath = $null
            $TxtSource.Text = "(Invalid - please select again)"
        }
    }

    $UpdateHostList = {
        $q = $TxtSearch.Text
        $tool = $CmbTool.SelectedItem
        
        if ($tool -eq "scp" -or $tool -eq "sftp") {
            $CurrentHosts = $script:SSHHosts
        } elseif ($tool -like "pscp*" -or $tool -like "psftp*") {
            $CurrentHosts = $script:PuTTYHosts
        } else {
            $CurrentHosts = @()
        }
        
        $matches = if ([string]::IsNullOrWhiteSpace($q)) {
            $CurrentHosts
        } else {
            $CurrentHosts | Where-Object { $_ -like "*$q*" }
        }
        
        $ListSingle.BeginUpdate()
        $ListBatch.BeginUpdate()
        $ListSingle.Items.Clear()
        $ListBatch.Items.Clear()
        
        foreach ($m in $matches) {
            [void]$ListSingle.Items.Add($m)
            $idx = $ListBatch.Items.Add($m)
            # Restore previous batch selection if it exists
            if ($script:BatchSelections.ContainsKey($m)) {
                $ListBatch.SetItemChecked($idx, $script:BatchSelections[$m])
            }
        }
        
        $ListSingle.EndUpdate()
        $ListBatch.EndUpdate()
        
        if ($ListSingle.Items.Count -gt 0) {
            $ListSingle.SelectedIndex = 0
        }
    }

    # --- 4. EVENT HANDLERS ---
    
    $TxtSearch.Add_TextChanged($UpdateHostList)
    $CmbTool.Add_SelectedIndexChanged($UpdateHostList)
    
    $ChkBatch.Add_CheckedChanged({
        $ListSingle.Visible = -not $ChkBatch.Checked
        $ListBatch.Visible = $ChkBatch.Checked
        
        # Clear batch selections when exiting batch mode
        if (-not $ChkBatch.Checked) {
            $script:BatchSelections.Clear()
        }
    })
    
    # Track batch selections as they change
    $ListBatch.Add_ItemCheck({
        param($sender, $e)
        $item = $ListBatch.Items[$e.Index]
        # Update selection state (will be applied after event completes)
        $script:BatchSelections[$item] = ($e.NewValue -eq [System.Windows.Forms.CheckState]::Checked)
    })
    
    $BtnBrowseFile.Add_Click({
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Multiselect = $true
        if ($dlg.ShowDialog() -eq "OK") {
            & $SetSource $dlg.FileNames
        }
    })
    
    $BtnBrowseFolder.Add_Click({
        $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
        if ($dlg.ShowDialog() -eq "OK") {
            & $SetSource $dlg.SelectedPath
        }
    })

    $BtnBrowseKey.Add_Click({
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Title = "Select SSH Private Key"
        $dlg.Filter = "All Files (*.*)|*.*|Private Keys (id_*)|id_*"
        $dlg.InitialDirectory = "$HOME\.ssh"
        if ($dlg.ShowDialog() -eq "OK") {
            $TxtKeyPath.Text = $dlg.FileName
        }
    })
    
    $Form.Add_DragEnter({
        if ($_.Data.GetDataPresent([System.Windows.Forms.DataFormats]::FileDrop)) {
            $_.Effect = [System.Windows.Forms.DragDropEffects]::Copy
            $GrpSource.BackColor = [System.Drawing.Color]::LightCyan
        }
    })
    
    $Form.Add_DragLeave({
        $GrpSource.BackColor = [System.Drawing.SystemColors]::Control
    })
    
    $Form.Add_DragDrop({
        $GrpSource.BackColor = [System.Drawing.SystemColors]::Control
        $files = $_.Data.GetData([System.Windows.Forms.DataFormats]::FileDrop)
        if ($files.Count -gt 0) {
            & $SetSource $files
        }
    })
    
    $BtnCancel.Add_Click({
        if ($script:CurrentProcess -and -not $script:CurrentProcess.HasExited) {
            & $Log "Cancelling transfer..." "Orange"
            $script:CancelFlag = $true
            try {
                $script:CurrentProcess.Kill()
            } catch {
                & $Log "Error cancelling: $_" "Red"
            }
        }
    })

    # --- 5. MAIN TRANSFER EXECUTION ---
    
    $BtnSend.Add_Click({
        # Validation
        if (-not $script:SelectedPath) {
            [System.Windows.Forms.MessageBox]::Show("Please select at least one file or folder.", "No Source Selected", "OK", "Warning")
            return
        }
        
        $Targets = if ($ChkBatch.Checked) {
            # Get all checked servers from our tracking dictionary, not just visible ones
            $checked = @()
            foreach ($server in $script:BatchSelections.Keys) {
                if ($script:BatchSelections[$server]) {
                    $checked += $server
                }
            }
            $checked
        } elseif ($ListSingle.SelectedItem) {
            @($ListSingle.SelectedItem)
        }
        
        if (-not $Targets -or $Targets.Count -eq 0) {
            [System.Windows.Forms.MessageBox]::Show("Please select at least one target server.", "No Server Selected", "OK", "Warning")
            return
        }
        
        $tool = $CmbTool.SelectedItem
        if (-not $tool -or $tool -eq "None") {
            & $Log "Error: No transfer tool selected!" "Red"
            return
        }
        
        $authMode = $CmbAuthMode.SelectedItem
        $Dest = $TxtDest.Text.Trim()
        
        # Validate destination path
        if ([string]::IsNullOrWhiteSpace($Dest)) {
            [System.Windows.Forms.MessageBox]::Show("Destination path cannot be empty.", "Invalid Destination", "OK", "Warning")
            return
        }
        
        # Check for potentially dangerous characters in destination
        if ($Dest -match '[\x00-\x1F]|[<>"|?*]') {
            & $Log "Warning: Destination path contains unusual characters" "Orange"
            $result = [System.Windows.Forms.MessageBox]::Show(
                "The destination path contains special characters that might cause issues:`n`n$Dest`n`nContinue anyway?",
                "Unusual Path Detected",
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            )
            if ($result -ne [System.Windows.Forms.DialogResult]::Yes) {
                return
            }
        }
        
        # PuTTY path normalization
        if ($tool -like "pscp*" -or $tool -like "psftp*") {
            if ($Dest -eq "~/" -or $Dest -eq "~") {
                $Dest = "."
            } elseif ($Dest.StartsWith("~/")) {
                $Dest = $Dest.Substring(2)
            }
        }

        # Disable controls during transfer
        $BtnSend.Enabled = $false
        $BtnCancel.Enabled = $true
        $ProgressBar.MarqueeAnimationSpeed = 30
        $script:CancelFlag = $false
        
        & $Log "=== TRANSFER SESSION STARTED ===" "Yellow"
        & $Log "Tool: $tool | Auth: $authMode | Targets: $($Targets.Count)" "Cyan"
        
        foreach ($srv in $Targets) {
            if ($script:CancelFlag) {
                & $Log "Transfer cancelled by user." "Orange"
                break
            }
            
            # Validate server name/address
            if ([string]::IsNullOrWhiteSpace($srv)) {
                & $Log "Skipping empty server entry" "Orange"
                continue
            }
            
            # Check for suspicious characters that might indicate command injection
            if ($srv -match '[\x00-\x1F;|&$`]|[<>]') {
                & $Log "ERROR: Server name contains invalid characters: $srv" "Red"
                & $Log "Skipping this server for security reasons" "Red"
                continue
            }
            
            # Validate server format (basic check)
            # Valid formats: hostname, user@hostname, hostname:port, user@hostname:port, IP addresses
            if ($srv -notmatch '^[a-zA-Z0-9]([a-zA-Z0-9._@:-]*[a-zA-Z0-9])?$') {
                & $Log "Warning: Server name has unusual format: $srv" "Orange"
                $result = [System.Windows.Forms.MessageBox]::Show(
                    "Server name has unusual format:`n`n$srv`n`nThis might be a typo or could be unsafe. Continue?",
                    "Unusual Server Name",
                    [System.Windows.Forms.MessageBoxButtons]::YesNo,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                )
                if ($result -ne [System.Windows.Forms.DialogResult]::Yes) {
                    continue
                }
            }
            
            & $Log "---" "Gray"
            & $Log "Target: $srv" "Cyan"

            # Build argument list
            $ArgList = @()
            
            # Authentication options
            switch ($authMode) {
                "SSH Key (no passphrase)" {
                    if ($tool -eq "scp" -or $tool -eq "sftp") {
                        $keyPath = $TxtKeyPath.Text.Trim()
                        if (Test-Path $keyPath) {
                            $ArgList += "-i"
                            $ArgList += "`"$keyPath`""
                            $ArgList += "-o"
                            $ArgList += "BatchMode=yes"
                            & $Log "Using SSH key (no passphrase): $keyPath" "Gray"
                        } else {
                            & $Log "Warning: Key not found: $keyPath" "Orange"
                        }
                    } elseif ($tool -like "pscp*") {
                        $keyPath = $TxtKeyPath.Text.Trim()
                        if (Test-Path $keyPath) {
                            $ArgList += "-i"
                            $ArgList += "`"$keyPath`""
                            $ArgList += "-batch"
                            & $Log "Using SSH key (no passphrase): $keyPath" "Gray"
                        }
                    }
                }
                
                "SSH Key (with passphrase)" {
                    if ($tool -eq "scp" -or $tool -eq "sftp") {
                        $keyPath = $TxtKeyPath.Text.Trim()
                        if (Test-Path $keyPath) {
                            $ArgList += "-i"
                            $ArgList += "`"$keyPath`""
                            & $Log "Using SSH key (with passphrase): $keyPath" "Gray"
                            & $Log "A window will open for passphrase entry..." "Orange"
                        }
                    } elseif ($tool -like "pscp*") {
                        $keyPath = $TxtKeyPath.Text.Trim()
                        if (Test-Path $keyPath) {
                            $ArgList += "-i"
                            $ArgList += "`"$keyPath`""
                            & $Log "Using SSH key (with passphrase): $keyPath" "Gray"
                            & $Log "A window will open for passphrase entry..." "Orange"
                        }
                    }
                }
                
                "Password" {
                    & $Log "Password authentication - A window will open for password entry..." "Orange"
                    # No additional args needed for interactive password
                }
                
                "PuTTY Pageant" {
                    if ($tool -like "pscp*") {
                        $ArgList += "-agent"
                        & $Log "Using PuTTY Pageant for authentication" "Gray"
                    } else {
                        & $Log "Warning: Pageant only works with PuTTY tools" "Orange"
                    }
                }
                
                "Auto (try key, then password)" {
                    # Let SSH try keys automatically, fall back to password
                    & $Log "Auto mode: Will try SSH keys, then password if needed" "Gray"
                }
            }
            
            # Host key checking
            if ($ChkStrictHostKey.Checked) {
                if ($tool -eq "scp" -or $tool -eq "sftp") {
                    $ArgList += "-o"
                    $ArgList += "StrictHostKeyChecking=no"
                    $ArgList += "-o"
                    $ArgList += "UserKnownHostsFile=/dev/null"
                } elseif ($tool -like "pscp*") {
                    # PuTTY automatically prompts for unknown hosts
                }
                & $Log "StrictHostKeyChecking disabled" "Gray"
            }
            
            # Verbose output
            if ($ChkVerbose.Checked) {
                if ($tool -eq "scp" -or $tool -eq "sftp") {
                    $ArgList += "-v"
                } elseif ($tool -like "pscp*") {
                    $ArgList += "-v"
                }
            }
            
            # Recursive transfer for directories
            if ($script:Recursive) {
                if ($tool -eq "scp" -or $tool -like "pscp*") {
                    $ArgList += "-r"
                }
            }
            
            # PuTTY-specific: force SCP protocol for root transfers
            if ($tool -like "pscp*" -and $srv -match "root") {
                $ArgList += "-scp"
            }
            
            # Source files/folders
            if ($script:SelectedPath -is [array]) {
                foreach ($f in $script:SelectedPath) {
                    $ArgList += (Quote-Arg $f)
                }
            } else {
                $ArgList += (Quote-Arg $script:SelectedPath)
            }
            
            # Destination
            $ArgList += (Quote-Arg "$($srv):$Dest")
            
            # Execute transfer
            $FinalArgs = $ArgList -join " "
            
            try {
                & $Log "Executing: $tool $FinalArgs" "DarkGray"
                
                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = $tool
                $psi.Arguments = $FinalArgs
                
                # Always allow interactive authentication (passwords/passphrases)
                # Note: Cannot set encoding when not redirecting output
                $psi.UseShellExecute = $false
                $psi.CreateNoWindow = $false
                $psi.RedirectStandardOutput = $false
                $psi.RedirectStandardError = $false

                $script:CurrentProcess = [System.Diagnostics.Process]::Start($psi)

                # Give the process more time to fully initialize its console window
                # This prevents "access denied" if password is entered too quickly
                Start-Sleep -Milliseconds 500
                
                # Try to bring the console window to the foreground for password entry
                try {
                    if (-not $script:CurrentProcess.HasExited) {
                        $mainWindowHandle = $script:CurrentProcess.MainWindowHandle
                        
                        # If MainWindowHandle is not available, try to get the console window
                        if ($mainWindowHandle -eq [IntPtr]::Zero) {
                            # Wait longer for window to appear (up to 2 seconds)
                            for ($i = 0; $i -lt 15; $i++) {
                                Start-Sleep -Milliseconds 150
                                $script:CurrentProcess.Refresh()
                                $mainWindowHandle = $script:CurrentProcess.MainWindowHandle
                                if ($mainWindowHandle -ne [IntPtr]::Zero) { break }
                            }
                        }
                        
                        if ($mainWindowHandle -ne [IntPtr]::Zero) {
                            # Restore window if minimized and bring to front
                            [WindowHelper]::ShowWindow($mainWindowHandle, [WindowHelper]::SW_RESTORE)
                            Start-Sleep -Milliseconds 100  # Small delay after restore
                            [WindowHelper]::SetForegroundWindow($mainWindowHandle)
                            & $Log "  Password window ready - you can now type your password" "Gray"
                        } else {
                            & $Log "  Note: Please check for password window (may be in background)" "Orange"
                        }
                    }
                } catch {
                    # Silently continue if focus fails - not critical
                    & $Log "  Note: Check for password window if needed" "Orange"
                }

                # Wait for completion while keeping UI responsive
                while (-not $script:CurrentProcess.HasExited) {
                    [System.Windows.Forms.Application]::DoEvents()
                    Start-Sleep -Milliseconds 50
                }

                # Check result
                if ($script:CancelFlag) {
                    & $Log "  Status: CANCELLED" "Red"
                } elseif ($script:CurrentProcess.ExitCode -eq 0) {
                    & $Log "  Status: SUCCESS" "Lime"
                } else {
                    & $Log "  Status: FAILED (Exit Code: $($script:CurrentProcess.ExitCode))" "Red"
                    & $Log "  Check the popup window for error details." "Gray"
                }
                
            } catch {
                & $Log "  Status: EXECUTION ERROR" "Red"
                & $Log "  Error: $_" "Red"
            }
        }
        
        # Re-enable controls
        $ProgressBar.MarqueeAnimationSpeed = 0
        $ProgressBar.Value = 0
        $BtnSend.Enabled = $true
        $BtnCancel.Enabled = $false
        
        & $Log "=== SESSION COMPLETE ===" "Yellow"
    })

    # --- 6. INITIALIZE TOOL LIST ---
    
    # Detect available transfer tools
    if (Get-Command "scp" -ErrorAction SilentlyContinue) {
        $CmbTool.Items.Add("scp")
    }
    if (Get-Command "sftp" -ErrorAction SilentlyContinue) {
        $CmbTool.Items.Add("sftp")
    }
    if (Get-Command "pscp" -ErrorAction SilentlyContinue) {
        $CmbTool.Items.Add("pscp")
    }
    if (Get-Command "psftp" -ErrorAction SilentlyContinue) {
        $CmbTool.Items.Add("psftp")
    }
    
    if ($CmbTool.Items.Count -gt 0) {
        $CmbTool.SelectedIndex = 0
    } else {
        $CmbTool.Items.Add("None")
        $CmbTool.SelectedIndex = 0
        $CmbTool.Enabled = $false
        & $Log "WARNING: No transfer tools found (scp, pscp, sftp, psftp)" "Red"
        & $Log "Please ensure OpenSSH or PuTTY tools are available in PATH" "Orange"
    }

    # Initial host list population
    & $UpdateHostList
    
    # Show the form
    [void]$Form.ShowDialog()
}

# Auto-execute if running as script (not dot-sourced)
if ($MyInvocation.InvocationName -ne '.') {
    Send2Linux
}

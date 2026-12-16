Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$b = New-Object System.Drawing.Bitmap 80,80
$g = [System.Drawing.Graphics]::FromImage($b)
$g.Clear([System.Drawing.Color]::Teal)
$g.Dispose()
[System.Windows.Forms.Clipboard]::SetImage($b)
$b.Dispose()

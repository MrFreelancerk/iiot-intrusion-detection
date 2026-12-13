<#
.SYNOPSIS
  Open the generated Word document in a hidden Word instance, fill in the table of
  contents and the lists of figures and tables, save it and export a PDF.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File finish_in_word.ps1 `
      -DocxPath ..\Academic-Project-Reference.docx -PdfPath ..\Academic-Project-Reference.pdf

  Needs Microsoft Word. Without Word, open the .docx in any editor and update the
  fields by hand (Ctrl+A, F9), then save as PDF.

  The step takes several minutes for the complete document. Close the .docx and the
  .pdf in other programs first, and do not close the Word window if one appears.
#>
param(
    [Parameter(Mandatory = $true)][string]$DocxPath,
    [Parameter(Mandatory = $true)][string]$PdfPath
)

$ErrorActionPreference = "Stop"
$DocxPath = (Resolve-Path -LiteralPath $DocxPath).Path
$PdfPath = [System.IO.Path]::GetFullPath($PdfPath)

function Wait-FileFree {
    # A file that was just written may still be held by a virus scanner or an indexer.
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        try {
            $stream = [System.IO.File]::Open($Path, 'Open', 'ReadWrite', 'None')
            $stream.Close()
            return
        }
        catch {
            Start-Sleep -Seconds 1
        }
    }
    throw "The file is in use by another program: $Path"
}

Wait-FileFree -Path $DocxPath
Wait-FileFree -Path $PdfPath

$step = "starting Word"
$word = New-Object -ComObject Word.Application
try {
    $word.Visible = $false
    $word.DisplayAlerts = 0

    $step = "opening the document"
    # Open(FileName, ConfirmConversions, ReadOnly, AddToRecentFiles)
    $document = $word.Documents.Open($DocxPath, $false, $false, $false)

    $step = "updating the fields"
    $document.Fields.Update() | Out-Null
    $step = "building the table of contents"
    foreach ($table in $document.TablesOfContents) { $table.Update() }
    $step = "building the lists of figures and tables"
    foreach ($table in $document.TablesOfFigures) { $table.Update() }
    $step = "repaginating"
    $document.Repaginate()
    $step = "updating the page numbers of the lists"
    foreach ($table in $document.TablesOfContents) { $table.UpdatePageNumbers() }
    foreach ($table in $document.TablesOfFigures) { $table.UpdatePageNumbers() }

    $step = "counting pages and words"
    $pages = $document.ComputeStatistics(2)
    $words = $document.ComputeStatistics(0)
    Write-Output ("pages={0} words={1} equations={2} tables={3} pictures={4} contents={5} lists={6}" -f `
        $pages, $words, $document.OMaths.Count, $document.Tables.Count, $document.InlineShapes.Count, `
        $document.TablesOfContents.Count, $document.TablesOfFigures.Count)

    $step = "saving the document"
    $document.Save()
    $step = "exporting the PDF"
    # ExportAsFixedFormat(file, PDF = 17, open, optimise for print = 0, all = 0, from, to, content = 0,
    #                     properties, IRM, heading bookmarks = 1, structure tags, bitmap fonts, PDF/A)
    $document.ExportAsFixedFormat($PdfPath, 17, $false, 0, 0, 1, 1, 0, $true, $true, 1, $true, $true, $false)
    $step = "closing the document"
    $document.Close($false)
    Write-Output "saved $DocxPath"
    Write-Output "exported $PdfPath"
}
catch {
    throw ("The Word step failed while {0}: {1}" -f $step, $_.Exception.Message)
}
finally {
    try { $word.Quit() } catch { }
    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($word) | Out-Null
}

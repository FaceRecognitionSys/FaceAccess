#Requires -Version 7.0
# Windows renderer for flat, explicit-coordinate project mxGraph pages only.
param([switch]$WriteExports)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing
function Get-Ink([string]$hex) { [Drawing.ColorTranslator]::FromHtml($hex) }
foreach($path in (git ls-files 'docs/*.drawio')){
    [xml]$xml=Get-Content -Raw -Encoding utf8 $path
    $page=$xml.mxfile.diagram.mxGraphModel
    $img=[Drawing.Bitmap]::new([int]$page.pageWidth,[int]$page.pageHeight)
    $g=[Drawing.Graphics]::FromImage($img)
    $g.Clear([Drawing.Color]::White)
    $g.SmoothingMode='AntiAlias'
    $g.TextRenderingHint='AntiAliasGridFit'
    $seen=@{}
    foreach($c in $page.root.mxCell){
        if($seen[$c.id]){throw "Duplicate $($c.id)"}
        $seen[$c.id]=1
        if(!$c.style){continue}
        $s=@{strokeWidth=1;strokeColor='#000000';fillColor='none';fontColor='#172B43';fontSize=18}
        foreach($kv in $c.style.Split(';')){
            $key,$val=$kv.Split('=',2)
            if($val){$s[$key]=$val}
        }
        $geom=$c.mxGeometry
        $pen=$null
        if($s.strokeColor -ne 'none'){
            $pen=[Drawing.Pen]::new((Get-Ink $s.strokeColor),[single]$s.strokeWidth)
            if($s.dashed -eq '1'){$pen.DashStyle='Dash'}
        }
        if($c.edge){
            $nodes=@($geom.SelectSingleNode('./mxPoint[@as="sourcePoint"]'))+@($geom.SelectNodes('./Array/mxPoint'))+@($geom.SelectSingleNode('./mxPoint[@as="targetPoint"]'))
            [Drawing.PointF[]]$points=foreach($n in $nodes){
                if(!$n -or $null -eq $n.x -or $null -eq $n.y){throw "Missing point $($c.id)"}
                [Drawing.PointF]::new($n.x,$n.y)
            }
            if($s.endArrow -ne 'none'){$pen.CustomEndCap=[Drawing.Drawing2D.AdjustableArrowCap]::new(4,5)}
            $g.DrawLines($pen,$points)
            $pen.Dispose()
            continue
        }
        $x=[single]$geom.x;$y=[single]$geom.y;$w=[single]$geom.width;$h=[single]$geom.height
        $shape=[Drawing.Drawing2D.GraphicsPath]::new()
        $rect=[Drawing.RectangleF]::new($x,$y,$w,$h)
        if($c.style.StartsWith('ellipse')){$shape.AddEllipse($rect)}
        elseif($c.style.StartsWith('rhombus')){
            $shape.AddPolygon([Drawing.PointF[]]@([Drawing.PointF]::new(($x+$w/2),$y),[Drawing.PointF]::new(($x+$w),($y+$h/2)),[Drawing.PointF]::new(($x+$w/2),($y+$h)),[Drawing.PointF]::new($x,($y+$h/2))))
        }elseif($s.shape -eq 'umlActor'){
            $m=$x+$w/2
            $g.DrawEllipse($pen,($m-16),$y,32,32)
            $g.DrawLine($pen,$m,($y+32),$m,($y+78))
            $g.DrawLine($pen,($m-38),($y+49),($m+38),($y+49))
            foreach($offset in -30,30){$g.DrawLine($pen,$m,($y+78),($m+$offset),($y+111))}
            $y+=112;$h-=112
        }else{$shape.AddRectangle($rect)}
        if($s.fillColor -ne 'none'){
            $ink=[Drawing.SolidBrush]::new((Get-Ink $s.fillColor))
            $g.FillPath($ink,$shape);$ink.Dispose()
        }
        if($pen){$g.DrawPath($pen,$shape);$pen.Dispose()}
        $shape.Dispose()
        if(!$c.value){continue}
        $pad=[single]$s.spacing
        if($c.style.StartsWith('rhombus')){$pad=$w*.21}
        if($c.style.StartsWith('ellipse')){$pad=$w*.095}
        $rect=[Drawing.RectangleF]::new(($x+$pad),$y,($w-2*$pad),$h)
        $fmt=[Drawing.StringFormat]::new()
        $fmt.Alignment=if($s.align -eq 'left'){'Near'}elseif($s.align -eq 'right'){'Far'}else{'Center'}
        $fmt.LineAlignment='Center'
        $ink=[Drawing.SolidBrush]::new((Get-Ink $s.fontColor))
        $size=[int]$s.fontSize
        do{
            $font=[Drawing.Font]::new('Segoe UI',$size,[Drawing.FontStyle][int]$s.fontStyle,[Drawing.GraphicsUnit]::Pixel)
            $measure=$g.MeasureString([string]$c.value,$font,[int]$rect.Width,$fmt)
            if($measure.Height -le $h+1){break}
            $font.Dispose();$size--
            if($size -lt 12){throw "Overflow $path $($c.id)"}
        }while($true)
        if($size -ne [int]$s.fontSize){
            if(!$WriteExports){throw "Resize required"}
            $c.style=$c.style -replace 'fontSize=\d+;',("fontSize=$size;")
        }
        # Use glyph outlines to avoid session-dependent font smoothing in PNGs.
        $label=[Drawing.Drawing2D.GraphicsPath]::new()
        $label.AddString([string]$c.value,$font.FontFamily,[int]$font.Style,$size,$rect,$fmt)
        $g.FillPath($ink,$label)
        $label.Dispose()
        $font.Dispose();$fmt.Dispose();$ink.Dispose()
    }
    $g.Dispose()
    $stream=[IO.MemoryStream]::new()
    $img.Save($stream,[Drawing.Imaging.ImageFormat]::Png)
    $out=[IO.Path]::ChangeExtension($path,'png')
    if($WriteExports){
        [IO.File]::WriteAllBytes($out,$stream.ToArray())
        $settings=[Xml.XmlWriterSettings]::new()
        $settings.Indent=$true
        $settings.NewLineHandling='Entitize'
        $settings.Encoding=[Text.UTF8Encoding]::new($false)
        $writer=[Xml.XmlWriter]::Create((Resolve-Path $path).Path,$settings)
        $xml.Save($writer)
        $writer.Dispose()
    }elseif([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream.ToArray())) -ne (Get-FileHash $out).Hash){throw "Export mismatch $out"}
    "$path $($img.Width)x$($img.Height) $($seen.Count) cells"
    $img.Dispose();$stream.Dispose()
}

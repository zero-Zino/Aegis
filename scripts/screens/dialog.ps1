# Answers the standard Windows file dialog of one program. Path 'cancel' cancels it.
param([int]$ProcessId,[string]$Path)
Add-Type @'
using System;using System.Text;using System.Runtime.InteropServices;
public class W{public delegate bool P(IntPtr h,IntPtr l);[DllImport("user32")]static extern bool EnumWindows(P p,IntPtr l);[DllImport("user32")]static extern bool EnumChildWindows(IntPtr h,P p,IntPtr l);[DllImport("user32")]static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);[DllImport("user32",CharSet=CharSet.Unicode)]static extern int GetClassName(IntPtr h,StringBuilder s,int n);[DllImport("user32")]static extern bool IsWindowVisible(IntPtr h);[DllImport("user32")]static extern int GetDlgCtrlID(IntPtr h);
[DllImport("user32",CharSet=CharSet.Unicode)]static extern IntPtr SendMessage(IntPtr h,uint m,IntPtr w,string l);[DllImport("user32",CharSet=CharSet.Unicode)]static extern IntPtr SendMessage(IntPtr h,uint m,IntPtr w,StringBuilder l);[DllImport("user32")]static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
static string C(IntPtr h){var a=new StringBuilder(200);GetClassName(h,a,200);return a.ToString();}
public static IntPtr Dialog(uint pid){var r=IntPtr.Zero;EnumWindows((h,l)=>{uint p;GetWindowThreadProcessId(h,out p);if(p==pid&&C(h)=="#32770"&&IsWindowVisible(h))r=h;return true;},IntPtr.Zero);return r;}
public static IntPtr Child(IntPtr d,string c,params int[] ids){var r=IntPtr.Zero;EnumChildWindows(d,(h,l)=>{if(C(h)==c&&IsWindowVisible(h)&&Array.IndexOf(ids,GetDlgCtrlID(h))>=0)r=h;return true;},IntPtr.Zero);return r;}
public static string Text(IntPtr h){var s=new StringBuilder(500);SendMessage(h,13,(IntPtr)500,s);return s.ToString();}
public static void Set(IntPtr h,string t){SendMessage(h,0xB1,IntPtr.Zero,(string)null);PostMessage(h,0xB1,IntPtr.Zero,(IntPtr)(-1));foreach(char c in t)PostMessage(h,0x102,(IntPtr)c,(IntPtr)1);}public static void Click(IntPtr h){PostMessage(h,0xF5,IntPtr.Zero,IntPtr.Zero);}}
'@
$z=[IntPtr]::Zero;$d=$z;$b=$z;$e=$z
for($i=0;$i -lt 100 -and ($b -eq $z -or $e -eq $z);$i++){Start-Sleep -m 100;$d=[W]::Dialog($ProcessId);if($d -ne $z){$e=[W]::Child($d,'Edit',1148,1001);$b=[W]::Child($d,'Button',$(if($Path -eq 'cancel'){2}else{1}))}}
if($b -eq $z -or $e -eq $z){'dialog not found';exit 1}
Start-Sleep -m 300;"suggested '$([W]::Text($e))'";if($Path -ne 'cancel'){[W]::Set($e,$Path);for($i=0;$i -lt 30 -and [W]::Text($e) -ne $Path;$i++){Start-Sleep -m 100}; if([W]::Text($e) -ne $Path){"typed text is '$([W]::Text($e))', cancelling";$b=[W]::Child($d,'Button',2)}}
[W]::Click($b);for($i=0;$i -lt 50 -and [W]::Dialog($ProcessId) -eq $d;$i++){Start-Sleep -m 100};if([W]::Dialog($ProcessId) -eq $d){'still open'}else{'closed'}

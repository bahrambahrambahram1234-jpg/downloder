import os, re, sys, tempfile, subprocess, threading, fcntl, time, json, select
import socket, ipaddress, hashlib, contextlib, shutil
from pathlib import Path
from urllib.parse import urlsplit, urljoin
import requests
from collections import deque
import signal, secrets
from dotenv import load_dotenv

LIMIT = 3_000_000_000
PART=45_000_000
DIRECT = set('mp4 mov webm mkv avi m4v jpg jpeg png gif webp pdf zip rar 7z gz txt csv docx xlsx pptx epub'.split())

DIRECT.update('flv mpg mpeg 3gp ts mts m2ts ogv wmv mxf vob divx avif bmp tif tiff heic heif jxl svg ico psd raw dng mp3 ogg oga opus aac flac wav m4a wma aiff alac amr mid mka srt vtt ass sub tar bz2 xz rar tgz zst doc ppt xls odt ods odp rtf md log xml json yaml yml mobi azw3 cbz cbr ttf otf woff woff2 stl obj blend'.split())
VIDEOS=set('mp4 mov webm mkv avi m4v flv mpg mpeg 3gp ts mts m2ts ogv wmv mxf vob divx'.split())
IMAGES=set('jpg jpeg png webp gif avif bmp tif tiff ico'.split())

def classify(url):
    try:
        u = urlsplit(url)
        if (len(url)>4096 or re.search(r'[\s\\\x00-\x1f]',url) or u.scheme!='https'
            or not u.hostname or u.netloc.lower()!=u.hostname or '.' not in u.hostname):
            return None
        ext = Path(u.path).suffix.lower()[1:]
        return ext if ext in DIRECT else 'social'
    except ValueError:
        return None

from html.parser import HTMLParser
DENO=shutil.which('deno') or shutil.which('deno',path=str(Path(sys.executable).parent))
def allowed_runtime(exe,argv):
    if not DENO or exe!=DENO:
        return False
    flags={'--ext=js','--no-code-cache','--no-prompt','--no-remote','--no-lock','--node-modules-dir=none','--no-config','--no-npm','--cached-only'}
    return list(argv[1:])==['--version'] or (argv[1:2]==['run'] and argv[-1]=='-' and
        {'--no-prompt','--no-remote','--no-config','--cached-only'} <= set(argv[2:-1]) <= flags)

def diagnostics():
    from importlib.metadata import version,PackageNotFoundError
    lines=['نسخه ۱۲.۲ • بررسی نصب']
    for name in ('yt-dlp','yt-dlp-ejs','deno'):
        try:
            lines.append(name+' '+version(name))
        except PackageNotFoundError:
            lines.append(name+' نصب نیست')
    try:
        ok=DENO and subprocess.run([DENO,'--version'],capture_output=True,timeout=6).returncode==0
    except (OSError,subprocess.TimeoutExpired):
        ok=False
    lines.append('اجرای Deno '+('✅' if ok else '❌'))
    return '\n'.join(lines)

class Embedded(HTMLParser):
    def __init__(self,base):
        super().__init__()
        self.base=base
        self.links={}
    def handle_starttag(self,tag,attrs):
        d=dict(attrs)
        raw=None
        if tag=='meta' and (d.get('property') or d.get('name') or d.get('itemprop') or '').lower() in ('og:video','og:video:url','og:video:secure_url','twitter:player:stream','contenturl','embedurl'):
            raw=d.get('content')
        elif tag in ('video','source','iframe'):
            raw=d.get('data-lazy-src') or d.get('data-src') or d.get('data-video-src') or d.get('src')
        elif tag=='link' and d.get('as')=='video':
            raw=d.get('href')
        if not raw or len(self.links)>=20:
            return
        link=urljoin(self.base,raw.strip())
        if link==self.base or not classify(link) or re.search(r'/(ads?|previews?|trailers?)/',link,re.I):
            return
        h=re.search(r'\d{3,4}',str(d.get('height') or d.get('label') or d.get('data-res') or ''))
        self.links[link]=int(h[0]) if h else None

def embedded_info(y,markup,base):
    import yt_dlp
    from yt_dlp.extractor import gen_extractor_classes
    parser=Embedded(base)
    parser.feed(markup)
    fmts=[]
    embeds=[]
    for link,height in parser.links.items():
        ext=classify(link)
        if ext in ('mp4','webm','mov','m4v'):
            fmts.append(dict(url=link,height=height,ext=ext,protocol='https',http_headers={'Referer':base}))
        elif urlsplit(link).path.lower().endswith(('.m3u8','.mpd')) or any(c.ie_key()!='Generic' and c.suitable(link) for c in gen_extractor_classes()):
            embeds.append(link)
    if fmts:
        return {'formats':fmts}
    if len(embeds)==1:
        try:
            return y.extract_info(embeds[0],download=False)
        except yt_dlp.utils.DownloadError as exc:
            detail=page_error(embeds[0],str(exc).lower())
            if detail:
                raise Problem('پخش‌کننده • '+detail)
            raise


class Problem(Exception):
    pass

def protect():
    # Only in the separate downloader, including redirect and CDN connections.
    resolve = socket.getaddrinfo
    def public(ip):
        a = ipaddress.ip_address(ip.split('%')[0])
        if getattr(a,'ipv4_mapped',None):
            a = a.ipv4_mapped
        if not a.is_global or a.is_multicast or a.is_reserved or a.is_link_local:
            raise OSError('non-public address')
    def safe(*args,**kwargs):
        entries = resolve(*args,**kwargs)
        for item in entries:
            public(item[4][0])
        return entries
    socket.getaddrinfo = safe
    def audit(event,args):
        if event=='socket.connect':
            addr=args[1]
            if not isinstance(addr,tuple) or addr[1] not in (80,443):
                raise OSError('port denied')
            try:
                public(addr[0])
            except ValueError:
                raise OSError('unresolved address')
        elif event=='subprocess.Popen' and not allowed_runtime(args[0],args[1]) and not (FF and args[0]==FF and '-format_whitelist' in args[1]):
            raise OSError('external tools disabled')
    sys.addaudithook(audit)

def direct(url, ext, folder):
    path=Path(folder)/('file.'+ext)
    with requests.get(url,stream=True,timeout=(6,16)) as r:
        if r.status_code==403:
            raise Problem('HTTP 403 • لینک مستقیم رد شد. لینک صفحهٔ اصلی پست رو بفرست تا ربات لینک فعلی فایل رو بررسی کنه.')
        r.raise_for_status()
        if r.headers.get('Content-Type','').lower().startswith('text/html'):
            raise Problem('لینک به صفحهٔ وب رسید. لینک مستقیم فایل رو بفرست.')
        cap=PART if ext in IMAGES else LIMIT
        total=int(r.headers.get('Content-Length') or 0)
        if total>cap:
            raise Problem('حجم فایل از سقف این نوع فایل بیشتره.')
        space(folder,total)
        if total>LIMIT:
            raise Problem('حجم فایل بالای ۳ گیگابایته.')
        with path.open('wb') as out:
            for chunk in r.iter_content(131072):
                if out.tell()+len(chunk)>cap:
                    raise Problem('حجم فایل بالای ۳ گیگابایته.')
                out.write(chunk)
    return path

def pin_url(url):
    for _ in range(6):
        host=urlsplit(url).hostname or ''
        if not classify(url) or not (host in ('pin.it','pinterest.com') or host.endswith('.pinterest.com')):
            raise Problem('لینک اصلی پین رو بفرست.')
        if '/pin/' in urlsplit(url).path:
            return url
        with requests.get(url,allow_redirects=False,stream=True,timeout=7) as r:
            if not r.is_redirect:
                break
            url=urljoin(url,r.headers['Location'])
    raise Problem('لینک مستقیم پین رو از مرورگر کپی کن.')

def pin_image(url, folder):
    import html
    with requests.get(url,stream=True,timeout=9) as r:
        r.raise_for_status()
        page=r.raw.read(2000000,decode_content=True).decode('utf8','ignore')
    for tag in re.findall(r'<meta\s[^>]+>',page,re.I):
        if 'og:image' in tag:
            m=re.search(r"""content=["']([^"']+)""",tag)
            if m:
                src=html.unescape(m[1])
                if classify(src) and (urlsplit(src).hostname or '').endswith(('.pinimg.com','.cdninstagram.com','.fbcdn.net')):
                    if '.pinimg.com/' in src:
                        original=re.sub(r'pinimg.com/[^/]+/', 'pinimg.com/originals/',src,count=1)
                        try:
                            return direct(original,'jpg',folder)
                        except (Problem,requests.RequestException):
                            pass
                    return direct(src,'jpg',folder)
    raise Problem('عکس یا ویدیوی عمومی پست پیدا نشد.')

class TooBig(Exception):
    pass

def size(f):
    return f.get('filesize') or f.get('filesize_approx') or 0

def choices(formats,mux):
    usable=[f for f in formats if not f.get('has_drm') and f.get('protocol') in ('https','http','m3u8_native','m3u8') and size(f)<=LIMIT]
    audios=[a for a in reversed(usable) if a.get('vcodec')=='none' and a.get('acodec')!='none' ]
    pairs=[]
    for v in usable:
        if v.get('vcodec')=='none':
            continue
        if v.get('acodec')!='none' and (v.get('acodec') or not audios):
            pairs.append([v])
        elif not any(f.get('acodec')!='none' for f in formats):
            pairs.append([v])
        elif mux:
            a=next((x for x in audios if size(x)+size(v)<=LIMIT-100000),None)
            if a:
                pairs.append([v,a])
    def quality(pair):
        f=pair[0]
        w,h=f.get('width') or 0,f.get('height') or 0
        return (w*h,max(w,h),f.get('fps') or 0,f.get('vbr') or f.get('tbr') or 0,len(pair)==1)
    return sorted(pairs,key=quality,reverse=True)

def photo_options(path,choice):
    from PIL import Image,ImageOps
    with Image.open(path) as image:
        w,h=image.size
        if image.getexif().get(274,1) in (5,6,7,8):
            w,h=h,w
        ext={'JPEG':'jpg','WEBP':'webp','GIF':'gif','PNG':'png','AVIF':'avif','BMP':'bmp','TIFF':'tiff','ICO':'ico'}.get(image.format,'img')
        options={'original':f'اصلی • {w}×{h}'}
        if w*h<=20000000 and not getattr(image,'is_animated',False):
            for edge in (2160,1440,1080,720,480):
                if edge>=max(w,h):
                    continue
                tw=max(1,round(w*edge/max(w,h)))
                th=max(1,round(h*edge/max(w,h)))
                options[str(edge)]=f'JPEG • {tw}×{th}'
                if choice==str(edge):
                    out=path.with_name('resized.jpg')
                    image.draft('RGB',(min(tw,th),min(tw,th)))
                    im=ImageOps.exif_transpose(image)
                    im.thumbnail((tw,th),Image.Resampling.LANCZOS)
                    im.convert('RGB').save(out,quality=94)
                    return out
    if choice=='original':
        return path.rename(path.with_name('photo.'+ext))
    if choice:
        raise Problem('اندازه تغییر کرده. دوباره لینک رو بفرست.')
    return {'menu':options,'title':'📷 اندازه عکس • گزینه‌های کوچک‌تر از فایل اصلی ساخته می‌شن.'}

def video_options(pairs):
    found={}
    for pair in pairs:
        f=pair[0]
        w,h=f.get('width'),f.get('height')
        fps=f.get('fps') or 0
        if not w and not h and found:
            continue
        key=f'{w or 0}x{h or 0}x{int(fps)}'
        if key in found:
            continue
        label=f'{w or "?"}×{h or "?"}' if w or h else 'کیفیت منبع'
        if len(pair)==1 and f.get('acodec')=='none':
            label+=' • بی‌صدا'
        if fps>30:
            label+=f' • {int(fps)}fps'
        if all(size(x) for x in pair):
            label+=f' • ~{sum(map(size,pair))/1e6:.1f} MB'
        found[key]=(label,pair)
    return found

def space(folder,n):
    if shutil.disk_usage(folder).free < n+64_000_000:
        raise Problem('فضای موقت هاست کافی نیست؛ کیفیت پایین‌تر رو انتخاب کن.')


def erome_target(url):
    u=urlsplit(url)
    if re.fullmatch(r'v\d+\.erome\.com',u.hostname or ''):
        match=re.fullmatch(r'/\d+/([\w-]+)/([\w-]+)\.mp4',u.path)
        if match:
            return 'https://www.erome.com/a/'+match[1],re.sub(r'_\d+p$','',match[2])
    if u.hostname in ('www.erome.com','erome.com') and u.path.startswith('/a/'):
        return url,None
    return None,None

class Album(HTMLParser):
    def __init__(self,base,target):
        super().__init__()
        self.base,self.target,self.clips=base,target,{}
    def handle_starttag(self,tag,attrs):
        if tag not in ('video','source','img'):
            return
        d=dict(attrs)
        raw=d.get('data-src') or d.get('src')
        if not raw:
            return
        src=urljoin(self.base,raw)
        ext=classify(src)
        if tag=='img' and ext!='gif':
            return
        if ext not in ('mp4','webm','gif') or not urlsplit(src).hostname.endswith('.erome.com'):
            return
        name=Path(urlsplit(src).path).stem
        key=re.sub(r'_\d+p$','',name)
        if self.target and self.target!=key:
            return
        height=re.search(r'(\d{3,4})p',name+' '+(d.get('label') or ''))
        self.clips.setdefault(key,{})[src]=dict(url=src,ext=ext,protocol='https',
            height=int(height[1]) if height else None,http_headers={'Referer':self.base})

def album_info(page,target,choice):
    with requests.get(page,timeout=(6,15),stream=True) as response:
        if response.status_code in (401,403,404,429):
            raise Problem(f'Erome • صفحهٔ آلبوم در دسترس نیست (HTTP {response.status_code}). لینک اصلی آلبوم عمومی رو بررسی کن.')
        response.raise_for_status()
        parser=Album(response.url,target)
        for i,chunk in enumerate(response.iter_content(65536)):
            parser.feed(chunk.decode('utf8','replace'))
            if i>=63:
                break
        parser.close()
    if not parser.clips:
        raise Problem('Erome • ویدیو در صفحهٔ عمومی آلبوم پیدا نشد. لینک اصلی صفحهٔ /a/ رو بفرست.')
    items=list(parser.clips.items())
    if len(items)>1 and not choice:
        return {'menu':{'clip/'+key:f'🎬 کلیپ {i}' for i,(key,_) in enumerate(items[:40],1)},
                'title':'کدوم کلیپ آلبوم رو می‌خوای؟'},'', ''
    _,_,rest=choice.partition('/')
    key,_,quality=rest.partition('/')
    key=key or items[0][0]
    if key not in parser.clips:
        raise Problem('آلبوم تغییر کرده. لینک رو دوباره بفرست.')
    return {'formats':list(parser.clips[key].values())},'clip/'+key+'/',quality

def http_status(msg):
    m=re.search(r'(?i)(?:\bhttp(?: error| status(?: code)?|/\d(?:\.\d)?)?[: ]+|\bstatus(?: code)?[:= ]+|^)(401|403|429)\b',msg.strip())
    return m[1] if m else None

def is_youtube(url):
    host=urlsplit(url).hostname or ''
    return host=='youtu.be' or host=='youtube.com' or host.endswith('.youtube.com')

def page_error(url,msg):
    host=urlsplit(url).hostname or ''
    if is_youtube(url):
        if 'not a bot' in msg or 'not a robot' in msg:
            return 'YouTube • تأیید انسانی برای این درخواست لازمه. ربات نمی‌تونه انجامش بده.'
        if 'sign in' in msg or 'login' in msg:
            return 'YouTube • سایت ورود یا تأیید سن می‌خواد. ربات فقط به ویدیوهای قابل دریافت بدون ورود دسترسی داره.'
        if 'javascript runtime' in msg or 'challenge solving' in msg:
            return 'YouTube • اجرای جاوااسکریپت مورد نیاز روی هاست در دسترس نیست.'
        if 'private video' in msg or 'members-only' in msg or 'age-restricted' in msg:
            return 'YouTube • ویدیو محدود است و دسترسی عمومی ندارد.'
        if 'video unavailable' in msg or 'video is unavailable' in msg or 'unavailable' in msg:
            return 'YouTube • ویدیو برای این درخواست در دسترس نیست. [YT-UNAVAILABLE]'
        if 'requested format' in msg or 'no formats' in msg:
            return 'YouTube • فرمت قابل دانلود پیدا نشد. [YT-FORMAT]'
    if http_status(msg)=='429':
        return 'سایت تعداد درخواست‌ها رو محدود کرده (HTTP 429). بعداً امتحان کن.'
    if http_status(msg)=='403':
        return 'سایت درخواست رو رد کرد (HTTP 403).'
    return None

def public_player(markup,base):
    # Read structured public video sources without running player code.
    formats={}
    for m in re.finditer(r'window\.initials\s*=\s*|<script[^>]+(?:application/ld\+json|id=["\x27](?:__NEXT_DATA__|initials|player-data)["\x27])[^>]*>\s*',markup,re.I):
        try:
            start=m.end()
            wrapped=markup.startswith('JSON.parse(',start)
            data,_=json.JSONDecoder().raw_decode(markup,start+11 if wrapped else start)
            if wrapped and isinstance(data,str):
                data=json.loads(data)
        except (ValueError,RecursionError):
            continue
        stack=[(data,'')]
        while stack:
            obj,label=stack.pop()
            if isinstance(obj,list):
                stack.extend((item,label) for item in obj)
            elif isinstance(obj,dict):
                label=str(obj.get('quality') or obj.get('label') or obj.get('height') or label)
                for k,v in obj.items():
                    if k.lower() in ('ads','related','trailer','preview','download','recommendations'):
                        continue
                    if isinstance(v,(dict,list)):
                        stack.append((v,label))
                    elif isinstance(v,str) and (k in ('contentUrl','videoUrl','src','fallback') or
                        (k=='url' and label) or re.fullmatch(r'\d{3,4}p',k)):
                        src=urljoin(base,v)
                        ext=classify(src)
                        if ext=='social' and (obj.get('type')=='video/mp4' or obj.get('mimeType')=='video/mp4'):
                            ext='mp4'
                        if ext not in ('mp4','webm'):
                            continue
                        h=re.search(r'\d{3,4}',label or k)
                        formats[src]=dict(url=src,protocol='https',ext=ext,height=int(h[0]) if h else None,
                                          http_headers={'Referer':base})
    return list(formats.values())[:24]


def fetch(url,folder,choice,blocked=None):
    requested=choice
    kind=classify(url)
    if not kind:
        raise Problem('لینک HTTPS معتبر بفرست.')
    album,target=erome_target(url)
    prefix=''
    if not album and kind!='social':
        if kind in IMAGES:
            return photo_options(direct(url,kind,folder),choice)
        if kind in VIDEOS and not choice:
            return {'menu':{'source':'کیفیت اصلی'},'title':'🎬 فایل مستقیم فقط یک نسخه داره.'}
        path=direct(url,kind,folder)
        if kind=='mp4':
            codec=audio_codec(path)
            if not codec:
                if not confirmed_silent(path):
                    raise Problem('فایل ویدیو یا صدای اون قابل خواندن نیست.')
                return path.rename(path.with_name('silent.mp4'))
            if codec!='aac':
                space(folder,path.stat().st_size)
                out=Path(folder)/'compatible.mp4'
                mux_local([path],out)
                if not audio_codec(out):
                    raise Problem('تبدیل صدای این فایل ناموفق بود.')
                return out
        return path
    if urlsplit(url).hostname=='pin.it':
        url=pin_url(url)
    host=urlsplit(url).hostname
    photo=host.endswith(('.pinterest.com','.instagram.com')) or host in ('pinterest.com','instagram.com')
    import yt_dlp
    def progress(d):
        if max(d.get('downloaded_bytes') or 0,d.get('total_bytes') or 0)>LIMIT:
            raise TooBig()
    options=dict(quiet=True,no_warnings=True,noprogress=True,noplaylist=True,
        playlist_items='1',cachedir=False,compat_opts={'no-certifi'},
        socket_timeout=10,retries=1,fragment_retries=1,extractor_retries=1,
        concurrent_fragment_downloads=2,skip_unavailable_fragments=False,
        hls_prefer_native=True,fixup='never',progress_hooks=[progress],
        enable_file_urls=False,proxy="",format='bv*')
    if is_youtube(url):
        # Allow audio/video combinations during metadata extraction.
        options['format']='bestvideo*+bestaudio/best' if FF else 'best'
    options['js_runtimes']={'deno':{'path':DENO}} if DENO else {}
    with yt_dlp.YoutubeDL(options) as y:
        try:
            if album:
                info,prefix,choice=album_info(album,target,choice)
                if 'menu' in info:
                    return info
            else:
                info=page_info(y,url)
        except yt_dlp.utils.DownloadError:
            if photo:
                return photo_options(pin_image(url,folder),choice)
            raise
        if info.get('entries') is not None:
            info=next(iter(info['entries']),None)
        if not info:
            if photo:
                return photo_options(pin_image(url,folder),choice)
            raise Problem('پست قابل دریافت نیست.')
        if info.get('is_live'):
            raise Problem('پخش زنده پشتیبانی نمی‌شه.')
        pairs=choices(info.get('formats') or [info],bool(FF))
        if not pairs:
            raise Problem('نسخه مناسب زیر ۳ گیگابایت پیدا نشد.')
        found=video_options(pairs)
        if not choice:
            return {'menu':{prefix+k:v[0] for k,v in found.items()},'title':'🎬 کیفیت رو انتخاب کن. فایل بالای ۴۵ مگابایت چندقسمتی فرستاده می‌شه.'}
        if choice not in found:
            raise Problem('این کیفیت دیگه در دسترس نیست. لینک رو مجدد بفرست.')
        candidates=[pair for pair in pairs if choice in video_options([pair])]
        candidates.sort(key=lambda pair: not (len(pair)==2 or pair[0].get('acodec')))
        attempted=set()
        denied=None
        if blocked:
            candidates=[pair for pair in candidates if tuple(f.get('url') for f in pair) not in blocked]
            if not candidates:
                raise Problem('HTTP 403 • سایت فایل رو رد کرد و صفحه لینک تازه‌ای برای همین کیفیت نداد.')
        silent=None
        missing_audio=False
        for pair in candidates[:4]:
            attempted.add(tuple(f.get('url') for f in pair))
            space(folder,sum(map(size,pair))*len(pair))
            for p in Path(folder).iterdir():
                if p.is_file() and p!=silent:
                    p.unlink()
            paths=[]
            try:
                for i,f in enumerate(pair):
                    ext=f.get('ext') or 'mp4'
                    if not re.fullmatch('[a-z0-9]{1,8}',ext):
                        raise Problem('پسوند ناشناخته.')
                    path=Path(folder)/('part%d.'%i+ext)
                    stream=f.copy()
                    headers={**(info.get('http_headers') or {}),**(f.get('http_headers') or {})}
                    if headers:
                        stream['http_headers']={k:v for k,v in headers.items() if k.lower() not in ('authorization','cookie','proxy-authorization')}
                    if not y.dl(str(path),stream)[0] or not path.is_file():
                        raise Problem('دریافت ویدیو کامل نشد.')
                    paths.append(path)
                if sum(p.stat().st_size for p in paths)>LIMIT:
                    continue
                if len(paths)==1:
                    if album and paths[0].suffix=='.gif':
                        from PIL import Image
                        with Image.open(paths[0]) as image:
                            if image.format=='GIF' and image.is_animated:
                                return paths[0]
                        continue
                    codec=audio_codec(paths[0])
                    if not codec:
                        if silent is None and (album or pair[0].get('acodec')=='none') and confirmed_silent(paths[0]):
                            silent=paths[0].rename(Path(folder)/('silent'+paths[0].suffix))
                        missing_audio=True
                        continue
                    if codec=='aac' and paths[0].suffix=='.mp4' and not pair[0]['protocol'].startswith('m3u8'):
                        return paths[0]
                out=Path(folder)/'clip.mp4'
                space(folder,sum(p.stat().st_size for p in paths))
                mux_local(paths,out)
                if out.exists() and 0<out.stat().st_size<=LIMIT and audio_codec(out):
                    return out
            except (yt_dlp.utils.DownloadError,yt_dlp.networking.exceptions.HTTPError) as err:
                detail=str(err).lower()
                denied=page_error(url,detail) or denied
                if denied and '429' in denied:
                    raise Problem(denied)
                continue
            except (TooBig,subprocess.CalledProcessError,subprocess.TimeoutExpired):
                continue
        if silent is not None:
            return silent
        if denied:
            if '403' in denied and not blocked:
                for leftover in Path(folder).iterdir():
                    if leftover.is_file():
                        leftover.unlink()
                return fetch(url,folder,requested,attempted)
            raise Problem('دریافت فایل • '+denied)
        if missing_audio:
            raise Problem('صدای این کیفیت قابل دریافت نبود. کیفیت دیگه‌ای رو امتحان کن.')
        raise Problem('دریافت یا ترکیب صدا و تصویر ناموفق بود. کیفیت دیگه‌ای رو امتحان کن.')

FF=None
def page_info(y,url):
    import html,yt_dlp
    try:
        return y.extract_info(url,download=False)
    except yt_dlp.utils.DownloadError as err:
        msg=str(err).lower()
        reason=page_error(url,msg)
        if reason:
            raise Problem('دریافت صفحه یا اطلاعات پخش • '+reason)
        if http_status(msg) or any(reason in msg for reason in ('drm','private','login','sign in','age verification','removed','paid','geo restricted')):
            raise
        if not any(reason in msg for reason in ('unsupported url','no video','unable to extract','no formats','requested format','no playable')):
            raise
        stage=next((code for phrase,code in [('unsupported url','URL'),('requested format','FORMAT'),('no formats','EMPTY'),('unable to extract','PARSE')] if phrase in msg),'VIDEO')
        from yt_dlp.extractor import gen_extractor_classes
        if any(c.ie_key()!='Generic' and c.suitable(url) for c in gen_extractor_classes()):
            try:
                return y.extract_info(url,download=False,ie_key='Generic')
            except yt_dlp.utils.DownloadError as secondary:
                if http_status(str(secondary)) or any(t in str(secondary).lower() for t in ('drm','login','private','verification')):
                    raise
        # Look only for public player sources, without executing page scripts.
        with requests.get(url,stream=True,timeout=(6,12)) as r:
            r.raise_for_status()
            if 'text/html' not in r.headers.get('Content-Type','').lower():
                raise Problem('صفحهٔ ویدیو پیدا نشد.')
            page=bytearray()
            for chunk in r.iter_content(65536):
                page.extend(chunk)
                if len(page)>=3000000:
                    break
            base=r.url
        markup=page.decode('utf8','replace')
        if re.search(r'<title[^>]*>\s*(just a moment|access denied|verify your age|human verification)',markup,re.I):
            raise Problem('سایت به جای ویدیو، صفحهٔ محدودیت یا تأیید نشون داد.')
        if re.search(r'(?i)(?:<title[^>]*>[^<]{0,60}(?:captcha|age verification|sign in|blocked)|id=["\x27](?:videoClosed|challenge-form)["\x27])',markup):
            raise Problem('صفحهٔ تأیید، ورود یا ویدیوی بسته دریافت شد. [PAGE-GATE]')
        sources=public_player(markup,base)
        if sources:
            return {'formats':sources}
        embedded=embedded_info(y,markup,base)
        if embedded:
            return embedded
        markup=html.unescape(page.decode('utf8','replace')).replace(r'\/','/').replace(r'\u002F','/').replace(r'\u0026','&')
        pattern=r"""(?ix)(?:["']?\b(?:contentUrl|video_url|video_alt_url\d*|videoUrl|file|src|videoSrc|source|url|(?:360|480|720|1080|1440|2160)p)["']?\s*[:=]\s*|property=["']og:video(?::url|:secure_url)?["']\s+content=)["']([^"'<>\s]{1,3500}?\.(?:mp4|webm|m3u8)(?:\?[^"'<>\s]*)?)["']"""
        manifest_error=False
        formats=[]
        seen=set()
        for m in re.finditer(pattern,markup):
            src=urljoin(base,m[1])
            if not classify(src) or src in seen or re.search(r'/(?:ads?|previews?|trailers?)/',src,re.I):
                continue
            seen.add(src)
            if len(seen)>24:
                break
            if urlsplit(src).path.lower().endswith('.m3u8'):
                if len(seen)<=3:
                    try:
                        return y.extract_info(src,download=False,ie_key='Generic')
                    except yt_dlp.utils.DownloadError as failure:
                        detail=page_error(src,str(failure).lower())
                        if detail:
                            raise Problem('فهرست پخش • '+detail)
                        manifest_error=True
                        continue
                continue
            h=re.search(r'(?<!\d)(240|360|480|540|720|1080|1440|2160)p?\b',m[0],re.I)
            formats.append(dict(url=src,protocol='https',ext=classify(src),height=int(h[1]) if h else None,
                                http_headers={'Referer':base}))
        if not formats:
            if manifest_error:
                raise Problem('فهرست پخش پیدا شد ولی قابل خواندن نبود. [HLS]')
            if len(page)>=3000000:
                code='LIMIT'
            elif re.search(r'window\.initials|xplayerSettings|player-data|__NEXT_DATA__|<video',markup,re.I):
                code='PLAYER'
            else:
                code='NO-PLAYER'
            raise Problem(f'لینک عمومی ویدیو پیدا نشد. [{stage}/{code}]')
        return {'formats':formats}

def input_args(p):
    return ['-protocol_whitelist','file','-format_whitelist','mov,matroska,webm,aac,mp3,ogg,mpegts,flv,mpeg,avi','-i',str(p)]

def confirmed_silent(path):
    if not FF:
        return False
    result=subprocess.run([FF,'-nostdin','-hide_banner','-xerror',*input_args(path),
        '-map','0:V:0','-frames:v','1','-f','null','-'],
        stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=45)
    return (result.returncode==0 and b'Audio:' not in result.stderr
            and re.search(rb'frame=\s*[1-9]',result.stderr) is not None)

def audio_codec(p):
    if not FF:
        raise Problem('برای بررسی صدا نصب FFmpeg رو چک کن.')
    result=subprocess.run([FF,'-nostdin','-hide_banner',*input_args(p),'-map','0:a:0','-frames:a','1','-f','null','-'],
                          stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=45)
    codec=re.search(rb'Stream #0:\d+[^\n]*?Audio: (\w+)',result.stderr)
    return codec[1].decode() if codec and result.returncode==0 else None

def mux_local(paths,out):
    args=[FF,'-nostdin','-loglevel','error','-y']
    for p in paths:
        args.extend(input_args(p))
    audio=['-c:a','copy'] if audio_codec(paths[-1])=='aac' else ['-c:a','aac','-b:a','192k','-threads','1']
    subprocess.run(args+['-map','0:v:0','-map',f'{len(paths)-1}:a:0','-c:v','copy',*audio,str(out)],
                   check=True,timeout=1200,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def worker():
    global FF
    FF=shutil.which('ffmpeg')
    if not FF:
        try:
            import imageio_ffmpeg
            FF=imageio_ffmpeg.get_ffmpeg_exe()
        except (ImportError, RuntimeError):
            pass
    protect()
    for line in sys.stdin:
        try:
            url,folder,choice=json.loads(line)
            with open(os.devnull,'w') as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                path=fetch(url,folder,choice)
            result=path if isinstance(path,dict) else {'name':path.name}
        except Problem as e:
            result={'error':str(e)}
        except Exception as e:
            msg=str(e).lower()
            reason='دریافت فایل ممکن نشد. لینک مستقیم همون پست رو امتحان کن.'
            for key,label in [('no video','ویدیویی پیدا نشد.'),('429','محدودیت تعداد درخواست‌ها.'),('403','سایت دسترسی رو رد کرد.'),('login','سایت دسترسی بدون ورود نداد.'),('sign in','سایت تأیید ورود می‌خواد.'),('format','فرمت مناسب با سقف ۳ گیگابایت پیدا نشد.'),('timed out','اتصال به سایت طول کشید.'),('unsupported','ویدیوی عمومی قابل دریافت پیدا نشد. لینک مستقیم فایل رو امتحان کن.'),('non-public','آدرس غیرعمومی مجاز نیست.')]:
                if key in msg:
                    reason=label
                    break
            result={'error':reason+' ('+type(e).__name__+')'}
        print(json.dumps(result),flush=True)

if __name__=='__main__' and sys.argv[1:]==['--worker']:
    worker()
    sys.exit()

load_dotenv(Path(__file__).with_name('.env'), interpolate=False)

TOKEN = os.getenv('BOT_TOKEN', '').strip()
OWNER = os.getenv('OWNER_ID', '').strip()
import time
status = {"connection":"starting","version":12}
child=None
cache={}
session=requests.Session()

def download(url,folder,job):
    global child
    if child is None or child.poll() is not None:
        env={k:v for k,v in os.environ.items() if k in ('PATH','LANG','VIRTUAL_ENV','PYTHONPATH','HOME')}
        child=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),'--worker'],
            env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,start_new_session=True)
    try:
        child.stdin.write(json.dumps([url,folder,job["choice"]])+'\n')
        child.stdin.flush()
        start=last=time.monotonic()
        while not select.select([child.stdout],[],[],0.4)[0]:
            if job['cancel']:
                raise Problem('لغو شد.')
            now=time.monotonic()
            if now-start>3600:
                raise Problem('زمان دانلود بیشتر از یک ساعت شد.')
            if now-last>=6:
                last=now
                try:
                    n=sum(p.stat().st_size for p in Path(folder).iterdir() if p.is_file())
                except OSError:
                    continue
                update_note(job, f'⬇️ دریافت • {n/1e6:.1f} مگابایت' if n else '🔎 بررسی کیفیت‌های موجود…')
        data=json.loads(child.stdout.readline())
    except Exception:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(child.pid,signal.SIGKILL)
        child.wait()
        child=None
        raise
    if 'error' in data:
        raise Problem(data['error'])
    if 'menu' in data:
        return data
    path=Path(folder)/Path(data['name']).name
    if not 0<path.stat().st_size<=LIMIT:
        raise Problem('فایل خالی یا بیشتر از ۳ گیگابایته.')
    return path

def send(kind, data, files=None):
    try:
        resp=session.post(f'https://api.telegram.org/bot{TOKEN}/send{kind.title()}',
                          data=data,files=files,timeout=(10,180),allow_redirects=False)
        if resp.status_code==429:
            delay=resp.json().get('parameters',{}).get('retry_after',3)
            if 0<delay<=60:
                time.sleep(delay+1)
                if files:
                    for _,stream in files.values():
                        stream.seek(0)
                resp=session.post(f'https://api.telegram.org/bot{TOKEN}/send{kind.title()}',data=data,files=files,timeout=(10,180),allow_redirects=False)
        if resp.status_code==400:
            return None
        if resp.status_code!=200:
            raise Problem('خطای ارسال تلگرام '+str(resp.status_code))
        return resp.json()['result']
    except requests.RequestException:
        raise Problem('اتصال به تلگرام هنگام ارسال قطع شد.')

import io
from collections import OrderedDict
FRIENDS={x.strip() for x in os.getenv('FRIEND_IDS','').split(',') if x.strip().isdigit()}
pending=deque()
gate=threading.Condition()
active=None
menus=OrderedDict()
HELP='لینک عمومی فایل یا پست مجاز رو بفرست. هر بار تا ۳ لینک.\nعکس و ویدیو با انتخاب کیفیت • فایل بزرگ به صورت قطعات ۴۵ مگابایتی\n/check بررسی نصب\n/status وضعیت من\n/cancel لغو کار جاری من\n/clear پاک کردن صف من\n/id شناسه من'

def ui(method, **data):
    try:
        r=requests.post(f'https://api.telegram.org/bot{TOKEN}/{method}',json=data,timeout=(3,6),allow_redirects=False)
        if r.status_code==200:
            return r.json().get('result')
        print(method,'HTTP',r.status_code,flush=True)
    except (ValueError,requests.RequestException):
        print(method,'network error',flush=True)

def tell(uid,text):
    return ui('sendMessage',chat_id=uid,text=text)

def btn(label,key,color='primary'):
    return dict(text=label,callback_data=key,style=color)

def note(job,text,rows):
    job['label']=text
    args=dict(chat_id=job['uid'],text=text,reply_markup={'inline_keyboard':rows})
    if job.get('mid'):
        if ui('editMessageText',message_id=job['mid'],**args):
            return
        if not rows or len(rows)>1:
            job.pop('mid',None)
        else:
            return
    result=ui('sendMessage',**args)
    if result:
        job['mid']=result['message_id']

def update_note(job,text,final=False):
    if text==job['label'] and job.get('mid'):
        return
    note(job,text,[] if final else [[btn('لغو','stop:'+job['id'],'danger')]])

def show_menu(job,info):
    rows=[]
    key=job['id']
    with gate:
        while len(menus)>=40:
            menus.popitem(last=False)
        menus[key]=(time.monotonic(),job['uid'],job['url'],list(info['menu']))
    for i,label in enumerate(info['menu'].values()):
        rows.append([btn(('⭐ ' if i==0 else '')+label,f'pick:{key}:{i}','primary' if i else 'success')])
    rows.append([btn('انصراف','drop:'+key,'danger')])
    note(job,info['title'],rows)

def check(job):
    if job['cancel']:
        raise Problem('لغو شد. قسمت‌های قبلی اگر ارسال شده باشن ناقصن.')

def upload(job,path):
    uid=job['uid']
    total=path.stat().st_size
    n=(total+PART-1)//PART
    if n>1:
        base='media-'+job['id']+path.suffix
        tell(uid,f'📦 {n} قسمت • همه رو در یک پوشه ذخیره کن. در 7-Zip روی فایل .001 گزینه Combine files رو بزن. قسمت‌ها به تنهایی قابل پخش نیستن.')
        with path.open('rb') as f:
            for i in range(1,n+1):
                check(job)
                if i==1 or i%4==0:
                    update_note(job,f'⬆️ ارسال بخش {i} از {n}')
                with io.BytesIO(f.read(PART)) as part:
                    result=send('document',{'chat_id':uid,'caption':f'{i}/{n}'},{'document':(f'{base}.{i:03}',part)})
                if not result:
                    raise Problem(f'ارسال بخش {i} ناموفق بود. مجموعه ناقصه.')
                if i<n:
                    time.sleep(1.1)
        return
    check(job)
    update_note(job,f'⬆️ ارسال • {total/1e6:.1f} MB',True)
    job['sending']=True
    for tag in (['video','document'] if path.suffix=='.mp4' and path.stem!='silent' else ['document']):
        with path.open('rb') as stream:
            params={'chat_id':uid}
            if tag=='document':
                params['disable_content_type_detection']='true'
            result=send(tag,params,{tag:('media'+path.suffix,stream)})
        if result:
            fid=result.get(tag,{}).get('file_id')
            if fid:
                if len(cache)>=128:
                    cache.pop(next(iter(cache)))
                cache[job['key']]=(tag,fid)
            return
    raise Problem('تلگرام فایل رو نپذیرفت.')

def process(job):
    uid=job['uid']
    if job['key'] in cache:
        tag,fid=cache[job['key']]
        if send(tag,{'chat_id':uid,tag:fid}):
            if job.get('mid'):
                update_note(job,'✅ ارسال شد.',True)
            return
        cache.pop(job['key'],None)
    update_note(job,'🔎 بررسی لینک…' if not job['choice'] else '⬇️ آماده‌سازی دانلود…')
    with tempfile.TemporaryDirectory() as folder:
        check(job)
        result=download(job['url'],folder,job)
        check(job)
        if isinstance(result,dict):
            show_menu(job,result)
            return
        if result.stem=='silent':
            tell(uid,'این نسخه ترک صوتی نداره. فایل اصلی رو بدون تبدیل می‌فرستم.')
        upload(job,result)
        update_note(job,f'✅ ارسال شد • {result.stat().st_size/1e6:.1f} MB',True)

def consume():
    global active
    while True:
        with gate:
            gate.wait_for(lambda:bool(pending))
            active=job=pending.popleft()
        try:
            process(job)
        except Exception as e:
            text=str(e) if isinstance(e,Problem) else 'خطای اجرا '+type(e).__name__
            update_note(job,text,True)
        finally:
            with gate:
                active=None

def enqueue(uid,url,choice='',mid=None):
    key=hashlib.sha256(json.dumps([uid,url,choice]).encode()).digest()
    with gate:
        mine=[j for j in list(pending)+([active] if active else []) if j['uid']==uid]
        if len(mine)>=3 or any(j['key']==key for j in mine):
            return False
        pending.append(dict(uid=uid,url=url,key=key,choice=choice,mid=mid,id=secrets.token_hex(5),
                            cancel=False,sending=False,label='آماده‌سازی'))
        gate.notify()
        return True

def stop(uid,key=None):
    with gate:
        if not active or active['uid']!=uid or (key and active['id']!=key):
            return 'دانلود فعالی نداری.'
        if active['sending']:
            return 'ارسال فایل شروع شده.'
        active['cancel']=True
        return 'در حال لغو…'

def click(uid,cb):
    parts=cb.get('data','').split(':')
    if len(parts)<2:
        return 'گزینه نامعتبر'
    cmd,key=parts[:2]
    if cmd=='stop':
        return stop(uid,key)
    mid=cb['message']['message_id']
    with gate:
        item=menus.get(key)
        if not item or item[1]!=uid or time.monotonic()-item[0]>900:
            return 'منو منقضی شده. دوباره لینک رو بفرست.'
        if cmd=='pick' and len(parts)==3 and parts[2].isdigit() and int(parts[2])<len(item[3]):
            if not enqueue(uid,item[2],item[3][int(parts[2])],mid):
                return 'درخواست تکراری یا صف پره.'
        elif cmd!='drop':
            return 'گزینه نامعتبر'
        del menus[key]
    if cmd=='drop':
        ui('editMessageText',chat_id=uid,message_id=mid,text='لغو شد.')
    return 'لغو شد' if cmd=='drop' else 'در صف قرار گرفت'

def handle(update):
    cb=update.get('callback_query')
    msg=cb.get('message',{}) if cb else update.get('message',{})
    uid=str((cb or msg).get('from',{}).get('id',''))
    if not uid.isdigit() or msg.get('chat',{}).get('type')!='private':
        return
    text=(msg.get('text') or msg.get('caption') or '').strip()
    if not cb and text=='/id':
        return tell(uid,'شناسه عددی شما '+uid)
    if uid!=OWNER and uid not in FRIENDS:
        if not cb and text=='/start':
            tell(uid,'ربات خصوصی است. شناسه شما '+uid)
        return
    if cb:
        return ui('answerCallbackQuery',callback_query_id=cb['id'],text=click(uid,cb))
    if text in ('/start','/help'):
        return tell(uid,'نسخه ۱۲.۲\n'+HELP)
    if text=='/check':
        return tell(uid,diagnostics())
    if text=='/cancel':
        return tell(uid,stop(uid))
    if text=='/clear':
        with gate:
            for job in list(pending):
                if job['uid']==uid:
                    pending.remove(job)
        return tell(uid,'صف انتظار شما پاک شد.')
    if text=='/status':
        with gate:
            label=active['label'] if active and active['uid']==uid else 'دانلود فعالی نداری.'
            count=sum(j['uid']==uid for j in pending)
        return tell(uid,label+f'\nدر انتظار • {count}')
    links=[u.rstrip('.,،!؟)') for u in re.findall(r'https://[^\s<>]+',text)]
    if not links:
        return tell(uid,HELP)
    added=sum(bool(classify(u)) and enqueue(uid,u) for u in links[:3])
    if added!=len(links) or added>1:
        tell(uid,f'{added} درخواست ثبت شد. حداکثر ۳ درخواست غیرتکراری برای هر نفر.')
def call(method, **params):
    r = requests.post(f'https://api.telegram.org/bot{TOKEN}/{method}',
                      data=params, timeout=(6,38), allow_redirects=False)
    if r.status_code != 200:
        status['connection'] = f'{method} HTTP {r.status_code}'
        print(status["connection"],flush=True)
        return None
    return r.json()['result']

def poll():
    if not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]{20,}', TOKEN):
        status['connection']='BOT_TOKEN missing or invalid format'
        return
    with open(Path(tempfile.gettempdir())/'telegram-poll.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        offset=0
        ready=False
        while True:
            try:
                if not ready:
                    bot=call('getMe')
                    if not bot or not call('deleteWebhook',drop_pending_updates='false'):
                        time.sleep(20)
                        continue
                    status['bot']='@'+bot['username']
                    print('Telegram connected',flush=True)
                    ready=True
                status['connection']='polling'
                batch=call('getUpdates',offset=offset,timeout=22,allowed_updates='["message","callback_query"]')
                if batch is None:
                    time.sleep(15)
                    continue
                for update in batch:
                    offset=update['update_id']+1
                    handle(update)
            except Exception as exc:
                status['connection']=type(exc).__name__
                print(status["connection"],flush=True)
                time.sleep(12)

if __name__=='__main__':
    print('SkyHost V12.2 worker starting',flush=True)
    if not OWNER:
        print('OWNER_ID missing: only /start and /id available',flush=True)
    threading.Thread(target=consume,daemon=True).start()
    poll()
    print(status['connection'],flush=True)
    sys.exit(1)

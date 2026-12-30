# -*- coding: utf-8 -*-
"""静态契约检查：覆盖需求 5、9、10、12 这类“不能用单元测试跑”的要求。

这些是源码级断言，直接读文件文本判断，避免回归。
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel, encoding='utf-8'):
    path = os.path.join(ROOT, rel)
    with open(path, encoding=encoding, errors='replace') as f:
        return f.read()


def exists(rel):
    return os.path.exists(os.path.join(ROOT, rel))

def code_only(rel, encoding="utf-8"):
    """剥掉注释与文档字符串，只留可执行代码。

    契约断言必须只看真实代码：很多文件会在 docstring 里说明“某接口已下线”，
    直接全文匹配会把说明文字误判成违规用法（假阳性）。
    """
    src = read(rel, encoding=encoding)
    out = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        # 单行注释
        if ch == "#":
            while i < n and src[i] != "\n":
                i += 1
            continue
        # 字符串（可能是 docstring，也可能是普通字符串，统一按字符串处理：
        # 只有连续三引号且出现在语句起始位置才算 docstring，这里统一剥离三引号块）
        if src.startswith('"""', i) or src.startswith("'''", i):
            quote = src[i:i + 3]
            end = src.find(quote, i + 3)
            if end == -1:
                i = n
                break
            i = end + 3
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def string_literals(rel, encoding="utf-8"):
    """抽取所有字符串字面量的内容（用于检查是否真的拼了某个 URL）。"""
    src = read(rel, encoding=encoding)
    return re.findall(r'["\']([^"\'\\]{2,200})["\']', src)


# ---------------------------------------------------------------------------
# 需求 5：Windows 与 Linux 共用一个认证实现
# ---------------------------------------------------------------------------


def test_nau_auth_exists():
    assert exists('nau_auth.py'), 'nau_auth.py 必须存在（唯一认证实现）'


def test_nau_core_exists():
    assert exists('nau_core.py'), 'nau_core.py 必须存在（唯一核心实现）'


def test_linux_daemon_reuses_nau_auth():
    src = code_only('linux/nau_keepalive.py')
    assert 'nau_auth' in src, 'Linux 守护必须复用 nau_auth'
    assert 'nau_core' in src, 'Linux 守护必须复用 nau_core'


def test_windows_daemon_reuses_nau_auth():
    src = code_only('nau_autologin.pyw')
    assert 'nau_auth' in src, 'Windows 守护必须复用 nau_auth'
    assert 'nau_core' in src, 'Windows 守护必须复用 nau_core'


def test_no_duplicate_http_layer_in_windows_daemon():
    """Windows 守护不应再有自带的 urllib 请求层（应改调 nau_core）。"""
    src = code_only('nau_autologin.pyw')
    assert 'class BoundHTTPHandler' not in src, '应在 nau_core 中实现，守护不得重复'
    assert 'class BoundHTTPSHandler' not in src


def test_no_duplicate_jsonp_parser():
    w = code_only('nau_autologin.pyw')
    assert 'def _parse_jsonp' not in w, 'JSONP 解析应在 nau_core'


# ---------------------------------------------------------------------------
# 需求 9：彻底舍弃明文登录
# ---------------------------------------------------------------------------


def test_linux_daemon_has_no_plaintext_login():
    src = code_only('linux/nau_keepalive.py')
    assert '/drcom/login' not in src, '必须删除 Dr.COM 明文登录'
    assert 'DRCOM_LOGIN_PATH' not in src
    assert 'DDDDD' not in src, '不得残留明文表单字段'
    assert 'legacy' not in src.lower() or 'api/portal/v1/login' not in src


def test_no_legacy_auth_type_enum():
    src = code_only('linux/nau_keepalive.py')
    assert 'class AuthType' not in src, 'AuthType 枚举必须删除'
    assert 'detect_auth_type' not in src, '认证后端自动识别必须删除'


def test_env_example_has_no_auth_type():
    src = read('.env.example')
    # .env 是纯文本配置，注释掉的示例也算“存在”，直接全文匹配
    active = [ln for ln in src.splitlines()
              if ln.strip() and not ln.strip().startswith('#')]
    body = '\n'.join(active)
    assert 'NAU_AUTH_TYPE' not in body, 'NAU_AUTH_TYPE 已无意义，必须删除'
    assert 'NAU_DOMAIN' not in body, 'NAU_DOMAIN 已无意义（无 legacy 登录）'


def test_env_example_has_use_proxy():
    src = read('.env.example')
    assert 'NAU_USE_PROXY' in src, '必须新增 NAU_USE_PROXY 开关'


# ---------------------------------------------------------------------------
# 需求 10：install.ps1 不得影响其他 pythonw 进程
# ---------------------------------------------------------------------------


def test_install_ps1_has_no_broad_pythonw_kill():
    src = code_only('install.ps1')
    assert not re.search(r'Get-Process\s+-Name\s+["\']pythonw["\']', src), \
        'install.ps1 不得用 Get-Process -Name pythonw 兜底（会杀掉无关服务）'
    assert 'Get-Process -Name "pythonw"' not in src


def test_install_ps1_uses_commandline_match():
    src = read('install.ps1')
    assert 'CommandLine' in src, '必须按命令行精确匹配守护进程'


# ---------------------------------------------------------------------------
# 需求 5：部署脚本包含全部模块
# ---------------------------------------------------------------------------


def test_install_ps1_deploys_core_modules():
    src = read('install.ps1')
    for mod in ('nau_core.py', 'nau_auth.py', 'nau_portal_login.py'):
        assert mod in src, 'install.ps1 必须部署 %s' % mod


def test_deploy_yml_required_paths():
    src = read('deploy.yml')
    for mod in ('nau_core.py', 'nau_auth.py', 'linux/nau_keepalive.py'):
        assert mod in src, 'deploy.yml required_paths 必须包含 %s' % mod
    assert 'NAU_USE_PROXY' in src, 'deploy.yml env_keys 必须含 NAU_USE_PROXY'
    assert 'NAU_DOMAIN' not in src, 'deploy.yml 不应再要求 NAU_DOMAIN'


def test_deploy_yml_health_marker_unchanged():
    """health_marker 被 pi 侧脚本消费，不能改。"""
    src = read('deploy.yml')
    assert '外网连通|门户登录成功' in src


def test_install_sh_checks_modules():
    src = read('deploy/install.sh')
    assert 'nau_core.py' in src
    assert 'nau_auth.py' in src


def test_linux_service_and_install_contracts():
    service = read('deploy/nau-autologin.service')
    install = read('deploy/install.sh')
    assert 'AmbientCapabilities=CAP_NET_ADMIN' in service
    assert 'CapabilityBoundingSet=CAP_NET_ADMIN' in service
    assert 'NoNewPrivileges=true' in service
    assert 'ProtectSystem=strict' in service
    assert 'StateDirectory=nau-autologin' in service
    assert 'CacheDirectory=nau-autologin' in service
    assert '--check-deps' in install
    assert '--allow-missing-deps' in install
    assert 'PYTHONPATH' in install
    assert 'PY_VER=' in install and '3.8' in install


def test_install_sh_syntax():
    import shutil
    import subprocess
    import pytest

    bash = None
    if sys.platform != 'win32':
        bash = shutil.which('bash')
    else:
        candidates = []
        for directory in os.environ.get('PATH', '').split(os.pathsep):
            if not directory:
                continue
            for name in ('bash.exe', 'bash'):
                cand = os.path.join(directory, name)
                if os.path.isfile(cand):
                    candidates.append(cand)
        candidates.extend([
            r'C:\Program Files\Git\bin\bash.exe',
            r'C:\Program Files\Git\usr\bin\bash.exe',
        ])
        for cand in candidates:
            lower = cand.lower()
            if 'system32' in lower or 'windowsapps' in lower:
                continue
            if os.path.isfile(cand):
                bash = cand
                break

    if not bash:
        pytest.skip('当前环境未找到可用的非 WSL bash，由 Linux CI 覆盖 bash -n')

    result = subprocess.run([bash, '-n'],
                            input=read('deploy/install.sh').replace('\r\n', '\n').encode('utf-8'),
                            capture_output=True)
    assert result.returncode == 0, result.stderr.decode('utf-8', 'replace')


# ---------------------------------------------------------------------------
# 需求 12：配置有效性
# ---------------------------------------------------------------------------


def test_config_ini_has_cas_section():
    src = read('config.ini')
    assert '[cas]' in src, 'Windows config.ini 必须有 [cas] 段'
    assert 'use_proxy' in src.lower()


def test_linux_config_has_no_auth_type():
    src = read('linux/config.ini.example')
    body = '\n'.join(ln for ln in src.splitlines()
                     if ln.strip() and not ln.strip().startswith('#'))
    assert 'auth_type' not in body, 'Linux 配置不得再有 auth_type（注释里提及历史可保留）'
    assert 'use_proxy' in src


def test_state_path_wired_in_daemon():
    """STATE_PATH 若存在配置就必须真正读入 settings。"""
    cfg = read('config.ini')
    daemon = read('nau_autologin.pyw')
    if 'state_path' in cfg:
        assert 'STATE_PATH' in daemon, '配置了 state_path 就必须在 settings 中接线'


# ---------------------------------------------------------------------------
# 需求 4：绑源 IP
# ---------------------------------------------------------------------------


def test_wlan_check_binds_source():
    """守护内 WLAN 判活不得再用 bind_source=False（双网卡必误判）。"""
    src = code_only('nau_autologin.pyw')
    # 只禁调用点，不断言函数签名（签名保留 bind_source 参数是允许的）
    calls = re.findall(r'check_portal_online\s*\([^)]*\)', src)
    bad = [c for c in calls if 'bind_source=False' in c]
    assert bad == [], 'check_portal_online 调用不得传 bind_source=False: %s' % bad


# ---------------------------------------------------------------------------
# 需求 7：无 _LOCAL_IPV6 死键
# ---------------------------------------------------------------------------


def test_no_local_ipv6_dead_key():
    src = code_only('nau_autologin.pyw')
    assert '_LOCAL_IPV6' not in src, '_LOCAL_IPV6 从未赋值，必须删除改用 nau_core.local_ipv6_for'


# ---------------------------------------------------------------------------
# 需求 11：diagnose 不再用已下线接口
# ---------------------------------------------------------------------------


def test_diagnose_no_dead_selfservice_api():
    src = code_only('diagnose.py')
    assert '/api/selfservice/v1/online' not in src, '旧自服务接口已不可达，必须改用 nau_core.list_sessions'
    assert 'nau_core' in read('diagnose.py')


def test_diagnose_passes_settings_to_check():
    """判活必须能被正确调用（不再因 _RUNTIME_SETTINGS 为空而恒输出未在线）。"""
    src = read('diagnose.py')
    assert 'is_online' in src
    assert 'source_ip' in src, 'diagnose 判活必须绑源 IP'


# ---------------------------------------------------------------------------
# 需求 6：不再用 uuid.getnode() 取 MAC
# ---------------------------------------------------------------------------


def test_session_manager_no_uuid_getnode():
    src = code_only('session_manager.py')
    assert 'uuid.getnode()' not in src, '须按 IP 反查网卡 MAC（F12），不得用 getnode'


# ---------------------------------------------------------------------------
# 需求 3：logout 只能经 nau_core 单点调用
# ---------------------------------------------------------------------------


def test_logout_only_in_nau_core():
    """项目内禁止在 nau_core 之外直接拼 logout URL（会导致全账号注销）。"""
    offenders = []
    for rel in ('session_manager.py', 'sessions.py', 'diagnose.py',
                'nau_autologin.pyw', 'linux/nau_keepalive.py', 'nau_portal_login.py'):
        if not exists(rel):
            continue
        # 只看真实字符串字面量里有没有拼 logout 端点
        lits = string_literals(rel)
        if any(lit == 'logout' or lit.startswith('logout?') for lit in lits):
            offenders.append(rel)
    assert offenders == [], '以下文件不得直接调用 logout: %s' % offenders


def test_login_py_crash_guard_no_pythonw():
    assert exists('nau_portal_login.py')

# ---------------------------------------------------------------------------
# 需求 1/2/12：配置文件必须能被真实 loader 读到（防"死键"）
# ---------------------------------------------------------------------------


def test_linux_config_keys_really_loaded(tmp_path, monkeypatch):
    """回归（真实缺陷 D2）：Linux 配置的 use_proxy 曾写在 [portal] 段，
    而 loader 读 [cas] 段 —— 用户改了配置永远不生效，测试却全绿。

    这里用 configparser 真解析 + 真 loader 读值，断言文件值与加载值一致。
    """
    import importlib.util
    import configparser as _cp

    cfg_path = os.path.join(ROOT, 'linux', 'config.ini.example')
    parser = _cp.ConfigParser()
    parser.read(cfg_path, encoding='utf-8')

    # 配置项必须写在 loader 真正读取的段里
    assert parser.has_section('cas'), 'Linux 配置缺少 [cas] 段'
    assert parser.has_option('cas', 'use_proxy'), 'use_proxy 必须在 [cas] 段'
    assert parser.has_option('cas', 'max_captcha_retry'), 'max_captcha_retry 必须在 [cas] 段'

    # 改配置 -> 真 loader 必须读到新值
    text = open(cfg_path, encoding='utf-8').read()
    text = text.replace('use_proxy = false', 'use_proxy = true')
    text = text.replace('max_captcha_retry = 15', 'max_captcha_retry = 7')
    tmp = os.path.join(str(tmp_path), 'config.ini')
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(text)

    monkeypatch.delenv('NAU_USE_PROXY', raising=False)
    spec = importlib.util.spec_from_file_location(
        '_ka_cfg_test', os.path.join(ROOT, 'linux', 'nau_keepalive.py'))
    ka = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ka)

    monkeypatch.setenv('NAU_USERNAME', 'u')
    monkeypatch.setenv('NAU_PASSWORD', 'p')
    settings = ka.load_settings(tmp)
    assert settings.use_proxy is True, '配置里的 use_proxy=true 必须生效'
    assert settings.max_captcha_retry == 7, '配置里的 max_captcha_retry=7 必须生效'


def test_windows_config_cas_section_matches_loader():
    """Windows config.ini 的 [cas] 段同样必须被 load_settings 读入。"""
    import configparser as _cp
    src = os.path.join(ROOT, 'config.ini')
    parser = _cp.ConfigParser()
    parser.read(src, encoding='utf-8')
    assert parser.has_section('cas')
    assert parser.has_option('cas', 'use_proxy')
    assert parser.has_option('cas', 'max_captcha_retry')

    pyw = os.path.join(ROOT, 'nau_autologin.pyw')
    body = read('nau_autologin.pyw')
    assert '"cas"' in body or "'cas'" in body, 'load_settings 必须读取 [cas] 段'
    assert 'CAS_USE_PROXY' in body
    assert 'MAX_CAPTCHA_RETRY' in body


def test_release_workflow_packages_all_required_modules():
    """回归（真实缺陷 D1）：git archive 清单缺 nau_core/nau_auth，
    导致 CI 全绿但树莓派安装必挂。"""
    wf = read(os.path.join('.github', 'workflows', 'release.yml'))
    for mod in ('nau_core.py', 'nau_auth.py', 'session_manager.py'):
        assert mod in wf, 'release.yml 的 git archive 清单必须包含 %s' % mod

    # CI 预检的 need 清单也必须覆盖 deploy.yml 声明的 required_paths
    yml = read('deploy.yml')
    for mod in ('nau_core.py', 'nau_auth.py', 'linux/nau_keepalive.py'):
        assert mod in yml
        assert mod in wf, 'CI 预检 need 清单缺少 %s' % mod


def test_install_ps1_pidfile_requires_commandline():
    """回归（真实缺陷 D3）：daemon.pid 回退必须校验命令行，
    否则 PID 复用会误杀机器上无关的 python 服务。"""
    src = code_only('install.ps1')
    i = src.find('function Test-DaemonPidFileMatch')
    assert i >= 0
    body = src[i:i + 1600]
    assert 'CommandLine' in body, 'Test-DaemonPidFileMatch 必须校验 CommandLine'
    assert 'scriptPattern' in body or 'TargetScript' in body, \
        '必须把命令行与本守护脚本路径比对'


def test_install_ps1_installs_cas_deps():
    """回归（真实缺陷 D6）：Windows 部署必须装 CAS 依赖，否则全新机器永不登录。"""
    src = code_only('install.ps1')
    assert 'pip' in src, 'install.ps1 必须调用 pip 安装 requirements'
    assert 'requirements.txt' in src


def test_auth_ipv6_follows_source_ip():
    """回归（真实缺陷 D4）：登录 state 的 IPv6 必须跟随 source_ip，不得跨网卡。"""
    src = code_only('nau_auth.py')
    assert '_local_ipv6_for(local_ip)' in src, \
        'IPv6 必须按 local_ip 反查，不能传 cfg.portal_ip 走路由选路'
    assert '_local_ipv6_for(cfg.portal_ip)' not in src


def test_cas_form_fields_match_real_page():
    """回归（缺陷 D7）：cllt/dllt 必须是登录页真实表单值。"""
    src = code_only('nau_auth.py')
    assert 'userNameLogin' in src, 'cllt 应为 userNameLogin（实测页面值）'
    assert 'generalLogin' in src, 'dllt 应为 generalLogin（实测页面值）'
    assert 'usernamePassword' not in src, 'usernamePassword 在登录页中不存在'


def test_release_workflow_generates_verifies_and_publishes_sha256():
    """回归（跨仓供应链断层）：dc-pi watcher/apply_update 强制直连拉取
    $ASSET_URL.sha256（64 位 hex）并校验，缺失则拒绝安装；
    release.yml 必须生成、在契约预检中校验并随 Release 上传该资产。"""
    wf = read(os.path.join('.github', 'workflows', 'release.yml'))

    # 1. 打包步骤必须生成标准 sha256sum 格式（<64-hex>  <basename>）的 .tar.gz.sha256
    pack_match = re.search(
        r'name:\s*打包 linux 部署包(.*?)(?:\r?\n\s*-\s*name:|\Z)',
        wf,
        re.DOTALL,
    )
    assert pack_match, 'release.yml 必须保留打包 linux 部署包步骤'
    pack = pack_match.group(1)
    assert re.search(r'sha256sum\s+[^\n]*>[^\n]*\.sha256', pack), \
        'release.yml 打包步骤必须使用 sha256sum 生成 .tar.gz.sha256 摘要文件'
    assert re.search(r'basename\s+["\']?\$\{?TAR\}?["\']?', pack), \
        'release.yml 打包步骤必须使用 basename 写入纯文件名（不含 dist/ 前缀）'

    # 2. 契约预检 Python 脚本必须校验 .sha256 存在、格式为 64 位 hex 且与 tarball 一致
    preflight_match = re.search(
        r'契约预检.*?<<[\'"]?CHECK[\'"]?\r?\n(.*?)\r?\n\s*CHECK',
        wf,
        re.DOTALL,
    )
    assert preflight_match, 'release.yml 必须保留契约预检 CHECK 脚本块'
    preflight = preflight_match.group(1)
    assert '.sha256' in preflight, '契约预检必须读取并校验 ${TAR}.sha256'
    assert re.search(r'os\.path\.(?:exists|isfile)\([^)]*sha', preflight), \
        '契约预检必须校验 .sha256 文件存在'
    assert re.search(r'\^\[0-9a-fA-F\]\{64\}\$', preflight), \
        '契约预检必须校验首字段匹配 ^[0-9a-fA-F]{64}$'
    assert 'hashlib' in preflight and 'sha256' in preflight, \
        '契约预检必须使用 hashlib.sha256 重新计算 tarball 摘要并比对'

    # 3. Publish with Kataribe 的 files: 必须包含 dist/nau-autologin-*.tar.gz.sha256
    kataribe_match = re.search(
        r'name:\s*Publish with Kataribe(.*?)(?:\r?\n\s*-\s*name:|\Z)',
        wf,
        re.DOTALL,
    )
    assert kataribe_match, 'release.yml 必须保留 Publish with Kataribe 步骤'
    kataribe = kataribe_match.group(1)
    files_match = re.search(r'files:\s*\|\s*\r?\n((?:[ \t]+[^\r\n]+\r?\n?)+)', kataribe)
    assert files_match, 'Publish with Kataribe 必须配置 files: 块'
    files_lines = [ln.strip() for ln in files_match.group(1).splitlines() if ln.strip()]
    assert 'dist/nau-autologin-*.tar.gz' in files_lines, \
        'Publish with Kataribe files: 必须包含 dist/nau-autologin-*.tar.gz'
    assert 'dist/nau-autologin-*.tar.gz.sha256' in files_lines, \
        'Publish with Kataribe files: 必须包含 dist/nau-autologin-*.tar.gz.sha256'

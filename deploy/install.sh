#!/usr/bin/env bash
# ========================================================
# NAU-AutoLogin Linux 幂等安装/升级脚本 (树莓派 dc-pi / Debian, 需 systemd)
#
# 用法:
#   sudo ./deploy/install.sh                                  # 从脚本所在仓库目录安装 (开发/scp 目录场景)
#   sudo ./deploy/install.sh nau-autologin-1.0.0-linux.tar.gz # 从 CI Release 包安装
#   sudo ./deploy/install.sh <源> --user <运行用户>            # 指定守护进程运行用户 (默认取 SUDO_USER)
#   sudo ./deploy/install.sh --allow-missing-deps            # 显式允许认证依赖缺失 (仅保活)
#
# 目录布局:
#   /opt/nau-autologin/releases/<ver>/   各版本完整解包
#   /opt/nau-autologin/current -> releases/<ver>   原子软链, 失败自动回滚
#   ~/.nau-autologin/{config.ini,.env}             配置与凭据 (跨版本保留, 不覆盖)
#
# 模块契约: 必需模块清单以 deploy.yml 的 required_paths 为准, 缺失即中止安装;
#           deploy.yml 缺失时回退到本脚本内置清单 (两者必须同步维护)。
# 依赖策略: 保活守护与 nau_core 为纯标准库实现；存在 requirements.txt 或 vendor
#           时 --check-deps 为硬门禁，失败触发回滚。纯标准库降级允许安装，但会
#           明确列出缺失认证依赖；--allow-missing-deps 可显式跳过硬门禁。
#
# 幂等性: 重复执行安全; 配置/凭据/单元只在缺失时写入; 升级仅切换软链。
# ========================================================
set -euo pipefail

SERVICE_NAME="nau-autologin"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="${APP_DIR:-/opt/nau-autologin}"

# deploy.yml 解析失败时的内置兜底清单 (必须与 deploy.yml 的 required_paths 保持一致)
BUILTIN_REQUIRED_PATHS=(
  session_manager.py
  nau_core.py
  nau_auth.py
  linux/nau_keepalive.py
  linux/config.ini.example
  .env.example
)

log()  { echo "[install] $*"; }
warn() { echo "[install][WARN] $*" >&2; }
die()  { echo "[install][ERROR] $*" >&2; exit 1; }

# 从 deploy.yml 读取 required_paths (单行 [a, b, c] 形式), 每行输出一个路径
read_required_paths_from_deploy_yml() {
  local yml="$1" line
  [ -f "$yml" ] || return 1
  line="$(grep -E '^[[:space:]]*required_paths[[:space:]]*:' "$yml" | head -n 1 || true)"
  [ -n "$line" ] || return 1
  printf '%s\n' "$line" \
    | sed 's/#.*$//' \
    | tr -d '[]"' \
    | cut -d: -f2- \
    | tr ',' '\n' \
    | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' \
    | sed '/^$/d'
}

# ---------- 参数解析 ----------
SRC=""
APP_USER="${SUDO_USER:-}"
ALLOW_MISSING_DEPS=0
while [ $# -gt 0 ]; do
  case "$1" in
    --allow-missing-deps) ALLOW_MISSING_DEPS=1; shift ;;
    --user)    [ $# -ge 2 ] || die "--user 需要参数"; APP_USER="$2"; shift 2 ;;
    --user=*)  APP_USER="${1#*=}"; shift ;;
    -h|--help) grep '^#' "$0" | tail -n +2 | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) if [ -z "$SRC" ]; then SRC="$1"; shift; else die "多余参数: $1"; fi ;;
  esac
done

# ---------- 前置检查 ----------
[ "$(id -u)" -eq 0 ] || die "请用 sudo 运行"
command -v systemctl >/dev/null || die "未检测到 systemd"
command -v python3   >/dev/null || die "未检测到 python3"

# 版本门禁: nau_keepalive.py 以 Python 3.8 为基线, 且 dataclass 的 slots 形参
# 自 3.10 才有 —— 低于 3.8 直接无法启动。没有这道检查时, 低版本会一路装完,
# 直到 systemctl restart 才炸, 排查成本极高 (2026-12-01 gpu220 上踩过一次)。
PY_VER="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || echo "0.0")"
if [ "$(printf '%s\n3.8\n' "$PY_VER" | sort -V | head -n 1)" != "3.8" ]; then
  die "Python 版本过低: 需要 >= 3.8, 当前 $PY_VER ($(python3 --version 2>&1))"
fi
log "Python 版本检查通过: $PY_VER"
if [ -z "$APP_USER" ]; then
  warn "未指定 --user 且无 SUDO_USER, 守护进程将以 root 运行 (不推荐)"
  APP_USER="root"
fi
id "$APP_USER" >/dev/null || die "运行用户不存在: $APP_USER"
APP_GROUP="$(id -gn "$APP_USER")"
USER_HOME="$(getent passwd "$APP_USER" | cut -d: -f6)"
[ -n "$USER_HOME" ] || die "无法解析 $APP_USER 的家目录"
CFG_DIR="$USER_HOME/.nau-autologin"

# ---------- 1. 解包 / 复制到 releases/<ver> ----------
if [ -z "$SRC" ]; then
  SRC="$SCRIPT_DIR/.."
fi
if [ -f "$SRC" ]; then
  case "$SRC" in *.tar.gz|*.tgz) ;; *) die "不支持的包格式: $SRC (需要 .tar.gz)" ;; esac
  VER="$(basename "$SRC")"; VER="${VER%.tar.gz}"; VER="${VER%.tgz}"
  VER="${VER#nau-autologin-}"; VER="${VER%-linux}"
  MODE="tarball"
elif [ -d "$SRC" ]; then
  [ -f "$SRC/session_manager.py" ] || die "目录 $SRC 不含 session_manager.py, 请指向仓库根"
  VER="dev-$(date +%Y%m%d%H%M%S)"
  MODE="dir"
else
  die "源不存在: $SRC (传 .tar.gz 包或仓库目录)"
fi

log "安装源: $SRC ($MODE, 版本 $VER)"
mkdir -p "$APP_DIR/releases"
STAGE="$(mktemp -d "$APP_DIR/releases/.stage-XXXXXX")"

if [ "$MODE" = "tarball" ]; then
  tar -xzf "$SRC" -C "$STAGE"
  # 兼容两种打包布局: 仓库根平铺, 或包内单一顶层目录
  # (dotglob: 点文件如 .env.example 必须随目录平移)
  shopt -s nullglob
  entries=("$STAGE"/*)
  if [ "${#entries[@]}" -eq 1 ] && [ -d "${entries[0]}" ]; then
    shopt -s dotglob
    mv "${entries[0]}"/* "$STAGE"/
    rmdir "${entries[0]}"
  fi
  shopt -u nullglob dotglob
else
  (cd "$SRC" && tar -cf - \
    --exclude=.git --exclude=__pycache__ --exclude='*.pyc' \
    --exclude=.venv --exclude=.env --exclude='*.log' --exclude='*.tar.gz' .) \
    | tar -xf - -C "$STAGE"
fi

# ---------- 1.1 模块完整性校验 (契约来源: deploy.yml 的 required_paths) ----------
REQUIRED_PATHS=()
while IFS= read -r req; do
  REQUIRED_PATHS+=("$req")
done < <(read_required_paths_from_deploy_yml "$STAGE/deploy.yml" || true)
if [ "${#REQUIRED_PATHS[@]}" -eq 0 ]; then
  warn "未能从 deploy.yml 解析 required_paths, 回退到脚本内置清单"
  REQUIRED_PATHS=("${BUILTIN_REQUIRED_PATHS[@]}")
fi

MISSING_PATHS=()
for req in "${REQUIRED_PATHS[@]}"; do
  if [ ! -f "$STAGE/$req" ]; then
    MISSING_PATHS+=("$req")
  fi
done
if [ "${#MISSING_PATHS[@]}" -gt 0 ]; then
  rm -rf "$STAGE"
  die "包内容缺少必需模块: ${MISSING_PATHS[*]} (清单来自 deploy.yml: required_paths)"
fi
log "模块完整性校验通过 (${#REQUIRED_PATHS[@]} 项必需模块全部就位)"

REL="$APP_DIR/releases/$VER"
rm -rf "$REL"          # 同版本重装 = 覆盖 (正在运行的旧实例靠已打开的文件句柄存活到 restart)
mv "$STAGE" "$REL"
chown -R "$APP_USER:$APP_GROUP" "$APP_DIR"

# ---------- 2. venv (可选; 失败只告警, 不阻断保活) ----------
# 保活守护与 nau_core 均为纯标准库实现, 仅 CAS 自动登录 (nau_auth) 需要第三方库,
# 因此 venv 创建或依赖安装失败时降级为系统 python3 继续安装, 只提示 CAS 登录不可用。
PY="$(command -v python3)"
VENV_OK=0
if [ -f "$REL/requirements.txt" ]; then
  log "检测到 requirements.txt, 尝试创建 venv 并安装 CAS 登录依赖 (需 python3-venv)"
  if python3 -m venv "$REL/.venv" >/dev/null 2>&1; then
    if "$REL/.venv/bin/pip" install --upgrade pip >/dev/null 2>&1 \
       && "$REL/.venv/bin/pip" install -r "$REL/requirements.txt"; then
      PY="$REL/.venv/bin/python3"
      VENV_OK=1
      log "依赖安装完成, 使用 venv 解释器: $PY"
    else
      warn "依赖安装失败, 已丢弃 venv 并改用系统 python3"
      warn "保活/判活为纯标准库实现不受影响; 仅 CAS 自动登录不可用, 如需启用请补装 python3-venv 后重跑本脚本"
      rm -rf "$REL/.venv"
    fi
  else
    warn "venv 创建失败 (常见原因: 缺少 python3-venv), 改用系统 python3"
    warn "保活/判活为纯标准库实现不受影响; 仅 CAS 自动登录需要第三方依赖"
  fi
else
  log "无 requirements.txt, 跳过 venv (保活守护为纯标准库实现)"
fi

# ---------- 3. 原子切换 current 软链 ----------
PREV_REL=""
if [ -L "$APP_DIR/current" ]; then
  PREV_REL="$(readlink "$APP_DIR/current")"
  case "$PREV_REL" in /*) ;; *) PREV_REL="$APP_DIR/$PREV_REL" ;; esac
fi
LNK="$APP_DIR/.current.new"
ln -sfn "$REL" "$LNK"
mv -Tf "$LNK" "$APP_DIR/current"
log "current -> $(readlink "$APP_DIR/current")"

# vendor 可由 Python 入口自动探测；同时传给安装健康检查，模拟服务环境。
VENDOR_DIR=""
if [ -d "$REL/vendor" ]; then
  VENDOR_DIR="$REL/vendor"
elif [ -d "$APP_DIR/current/vendor" ]; then
  VENDOR_DIR="$APP_DIR/current/vendor"
fi
if [ -n "$VENDOR_DIR" ]; then
  export PYTHONPATH="$VENDOR_DIR${PYTHONPATH:+:$PYTHONPATH}"
  log "已检测到 vendor 依赖目录: $VENDOR_DIR"
else
  log "未检测到 vendor，使用 venv 或系统 Python 的依赖"
fi
# 仅在 venv 实际安装成功或检测到 vendor 目录时启用硬门禁；
# venv 创建/安装失败且无 vendor 时沿用纯标准库降级语义（告警但不阻断安装）。
DEPS_REQUIRED=0
if [ "$ALLOW_MISSING_DEPS" -eq 0 ] && { [ "$VENV_OK" -eq 1 ] || [ -n "$VENDOR_DIR" ]; }; then
  DEPS_REQUIRED=1
fi

# ---------- 4. 写配置与凭据 (只写缺失项, 永不覆盖) ----------
mkdir -p "$CFG_DIR"
chown "$APP_USER:$APP_GROUP" "$CFG_DIR"
chmod 0700 "$CFG_DIR"
if [ ! -f "$CFG_DIR/config.ini" ]; then
  install -m 0644 -o "$APP_USER" -g "$APP_GROUP" "$REL/linux/config.ini.example" "$CFG_DIR/config.ini"
  log "已写入默认配置: $CFG_DIR/config.ini"
else
  log "配置已存在, 保持不变: $CFG_DIR/config.ini"
fi
if [ ! -f "$CFG_DIR/.env" ]; then
  install -m 0600 -o "$APP_USER" -g "$APP_GROUP" "$REL/.env.example" "$CFG_DIR/.env"
  warn "已生成凭据模板: $CFG_DIR/.env —— 请立即填写 NAU_USERNAME / NAU_PASSWORD 后重新执行本脚本!"
else
  log "凭据文件已存在, 保持不变: $CFG_DIR/.env"
fi

# ---------- 5. systemd 单元 + 启动 ----------
sed -e "s|__APP_USER__|$APP_USER|g" \
    -e "s|__APP_DIR__|$APP_DIR|g" \
    -e "s|__PYTHON__|$PY|g" \
    "$SCRIPT_DIR/nau-autologin.service" > "/etc/systemd/system/$SERVICE_NAME.service"
systemctl daemon-reload
systemctl enable "$SERVICE_NAME" >/dev/null 2>&1
systemctl restart "$SERVICE_NAME"

# ---------- 6. 健康检查 (失败自动回滚) ----------
sleep 3
HEALTH_OK=1
systemctl is-active --quiet "$SERVICE_NAME" || HEALTH_OK=0
if [ "$HEALTH_OK" -eq 1 ]; then
  if runuser -u "$APP_USER" -- env HOME="$USER_HOME" NAU_CONFIG_DIR="$CFG_DIR" \
      PYTHONPATH="${PYTHONPATH:-}" \
      "$PY" "$REL/linux/nau_keepalive.py" --check-deps; then
    log "认证依赖自检通过"
  else
    if [ "$DEPS_REQUIRED" -eq 1 ]; then
      warn "认证依赖自检失败，触发安装回滚 (可用 --allow-missing-deps 显式降级)"
      HEALTH_OK=0
    else
      warn "纯标准库降级模式: 认证依赖缺失，自动登录不可用；请补装 requirements.txt 或 vendor"
    fi
  fi
fi
if [ "$HEALTH_OK" -eq 1 ]; then
  log "服务已 active, 以 $APP_USER 运行单轮检测 (--once, 在 i-NAU 网内会真实登录一次)..."
  if runuser -u "$APP_USER" -- env HOME="$USER_HOME" NAU_CONFIG_DIR="$CFG_DIR" \
      PYTHONPATH="${PYTHONPATH:-}" \
      "$PY" "$REL/linux/nau_keepalive.py" --once; then
    log "单轮检测通过: 外网连通或门户登录成功"
  else
    warn "单轮检测未通过 (本机不在 i-NAU 网内属预期); 服务保持运行, 将按周期自动重试"
  fi
  log "安装完成: journalctl -u $SERVICE_NAME -f 查看实时日志"
else
  warn "服务健康检查未通过, 最近日志:"
  journalctl -u "$SERVICE_NAME" -n 30 --no-pager || true
  if [ -n "$PREV_REL" ] && [ -d "$PREV_REL" ] && [ "$PREV_REL" != "$REL" ]; then
    warn "自动回滚到上一版本: $PREV_REL"
    ln -sfn "$PREV_REL" "$LNK"
    mv -Tf "$LNK" "$APP_DIR/current"
    systemctl restart "$SERVICE_NAME"
    sleep 3
    if systemctl is-active --quiet "$SERVICE_NAME"; then
      log "回滚成功, 旧版本继续服务; 新版本 $REL 已保留在 releases/ 供排查"
    else
      die "回滚后服务仍异常, 请排查: journalctl -u $SERVICE_NAME -e"
    fi
  else
    warn "首次安装健康检查失败，停止并禁用服务并清理 current 软链"
    systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
    systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
    rm -f "$APP_DIR/current"
    die "无上一版本可回滚, 请排查: journalctl -u $SERVICE_NAME -e"
  fi
fi

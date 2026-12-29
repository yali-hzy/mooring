# Source after activating the environment. Set PY explicitly to override it.
export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8
if [ -z "${PY:-}" ]; then
    PY=$(command -v python || command -v python3) || {
        echo 'Activate a Python 3.11 environment or set PY to its interpreter.' >&2
        return 1
    }
fi
export PY

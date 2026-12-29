# Fedora sources profile.d for both login and interactive non-login Bash.
# Never change scripts, other shells, or the user's existing startup files.
if [ -n "${BASH_VERSION:-}" ]; then
    case $- in
        *i*)
            if [ -r "${XDG_CONFIG_HOME:-$HOME/.config}/bash/symbi.bash" ]; then
                . "${XDG_CONFIG_HOME:-$HOME/.config}/bash/symbi.bash"
            else
                . /usr/share/symbiont/defaults/bash/symbi.bash
            fi
            ;;
    esac
fi

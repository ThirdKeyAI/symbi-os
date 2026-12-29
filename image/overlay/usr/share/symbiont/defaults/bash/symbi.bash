# Symbi OS interactive defaults. Edit this seeded copy to customize your shell.
[[ $- == *i* ]] || return
[[ ${SYMBI_SHELL_INITIALIZED:-} == 1 ]] && return
SYMBI_SHELL_INITIALIZED=1

shopt -s histappend checkwinsize
HISTCONTROL=ignoreboth
HISTSIZE=32768
HISTFILESIZE=32768
export EDITOR=${EDITOR:-nvim}
export VISUAL=${VISUAL:-$EDITOR}

# Keep an explicit Readline choice. Otherwise use the image's seeded defaults.
if [[ ! -v INPUTRC && ! -e $HOME/.inputrc ]]; then
    if [[ -r ${XDG_CONFIG_HOME:-$HOME/.config}/readline/inputrc ]]; then
        export INPUTRC=${XDG_CONFIG_HOME:-$HOME/.config}/readline/inputrc
    else
        export INPUTRC=/usr/share/symbiont/defaults/readline/inputrc
    fi
    bind -f "$INPUTRC"
fi
if [[ ! -v BASH_COMPLETION_VERSINFO && -r /usr/share/bash-completion/bash_completion ]]; then
    source /usr/share/bash-completion/bash_completion
fi

# No prompt subprocesses or project-controlled hooks. Kitty renders these Nerd
# Font glyphs; users can replace PS1 here or later in their own .bashrc.
if [[ ${TERM:-dumb} != dumb ]]; then
    PS1='\[\e[38;2;122;162;247m\] \w\[\e[0m\]\n\[\e[38;2;125;207;255m\]❯\[\e[0m\] '
fi

if [[ -x /usr/bin/eza ]]; then
    alias ls='eza -lh --group-directories-first --icons=auto'
    alias lsa='ls -a'
    alias lt='eza --tree --level=2 --long --icons=auto --git'
    alias lta='lt -a'
fi
alias ..='cd ..'
alias ...='cd ../..'
alias ....='cd ../../..'
alias t='tmux new-session -A -s main'
alias g='git'
n() { if (( $# )); then /usr/bin/nvim "$@"; else /usr/bin/nvim .; fi; }

# Evaluate only installed image-owned integrations, never a PATH/project helper.
if [[ -x /usr/bin/zoxide ]]; then
    eval "$(/usr/bin/zoxide init bash)"
    zd() {
        if (( $# == 0 )); then
            builtin cd ~
        elif [[ $1 == -* ]]; then
            builtin cd "$@"
        elif (( $# == 1 )) && [[ -d $1 ]]; then
            builtin cd -- "$1"
        else
            z "$@"
        fi
    }
    alias cd=zd
fi
if [[ -x /usr/bin/fzf ]]; then
    eval "$(/usr/bin/fzf --bash)"
    ff() { /usr/bin/fzf --preview '/usr/bin/bash /usr/libexec/symbi-fzf-preview {}' "$@"; }
fi

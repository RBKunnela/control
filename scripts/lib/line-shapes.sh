#!/usr/bin/env bash
# The YAML line shapes scripts/check-demo-files.sh reads, under which no value
# spans lines: KEY:, KEY: VALUE, - KEY:, - KEY: VALUE and - VALUE, each with an
# optional ` #` comment after it. VALUE is one plain scalar, one double-quoted
# scalar with no escape, or a flow sequence of those on one line; a src's info
# may also be a flow mapping of KEY: item on one line. A single quote is read
# only inside a double-quoted value or a comment. The caller defines
# shape <index> <message>, which refuses the line and does not return.
dq_shape='^"[^"\\]*"'

# plain <index> <line> <value>: refuses what is not one plain scalar read here.
plain() {
  [[ -n "$3" ]] || shape "$1" "\"$2\" holds an empty value"
  [[ "$3" != *\'* ]] ||
    shape "$1" "\"$2\" holds a single quote, which this check does not read outside a double-quoted value or a comment"
  [[ "$3" != *[\"#\[\]\{\}]* ]] || shape "$1" "the plain value \"$3\" holds one of \" # [ ] { }"
  [[ "$3" != [\&\*\!\|\>\?%@\`\ ]* && "$3" != '- '* ]] ||
    shape "$1" "the plain value \"$3\" starts with an indicator this check does not read"
  [[ "$3" != *': '* && "$3" != *: ]] || shape "$1" "the plain value \"$3\" holds \": \" or ends with \":\""
}

# flow <index> <line> <text> <closer> <keyed>: one flow collection on its line,
# its items plain or double-quoted; sets after to what follows it.
flow() {
  local s="${3:1}" item
  while :; do
    s="${s#"${s%%[! ]*}"}"
    [[ -n "${s}" ]] || shape "$1" "\"$2\" holds a flow collection that does not close on its line"
    if [[ $5 -eq 1 ]]; then
      [[ "${s}" =~ ^[a-z_][a-z0-9_.]*:\ +(.*)$ ]] ||
        shape "$1" "the flow mapping on \"$2\" holds an entry that is not KEY: VALUE"
      s="${BASH_REMATCH[1]}"
    fi
    if [[ "${s}" =~ ${dq_shape} ]]; then
      s="${s:${#BASH_REMATCH[0]}}"
    else
      [[ "${s}" != \"* ]] || shape "$1" "\"$2\" holds a double-quoted value that does not close or holds an escape"
      if [[ "$4" == "]" ]]; then item="${s%%[],]*}"; else item="${s%%[,\}]*}"; fi
      s="${s:${#item}}"
      item="${item%"${item##*[! ]}"}"
      plain "$1" "$2" "${item}"
    fi
    s="${s#"${s%%[! ]*}"}"
    case "${s}" in
      ,*) s="${s:1}" ;;
      "$4"*) after="${s:1}"; return ;;
      *) shape "$1" "\"$2\" holds a flow collection that does not close on its line" ;;
    esac
  done
}

# value <index> <line> <key> <text>: one VALUE and an optional comment.
value() {
  local v="$4"
  after=""
  case "${v}" in
    \"*)
      [[ "${v}" =~ ${dq_shape} ]] ||
        shape "$1" "\"$2\" holds a double-quoted value that does not close or holds an escape"
      after="${v:${#BASH_REMATCH[0]}}"
      ;;
    \[*) flow "$1" "$2" "${v}" "]" 0 ;;
    \{*)
      [[ "$3" == info ]] || shape "$1" "\"$2\" holds a flow mapping, which this check reads only as an info"
      flow "$1" "$2" "${v}" "}" 1
      ;;
    *)
      after="${v#"${v%%#*}"}"
      v="${v%%#*}"
      [[ -z "${after}" || "${v}" == *' ' ]] || v+="${after}"
      v="${v%"${v##*[! ]}"}"
      plain "$1" "$2" "${v}"
      return
      ;;
  esac
  [[ "${after}" =~ ^(\ +(#.*)?)?$ ]] || shape "$1" "\"$2\" holds \"${after}\" after its value"
}

package sbi

import "strings"

// RFC 2045 section 7 uses RFC 822 msg-id/addr-spec. Remove only syntactic
// CFWS and the outer brackets; keep quoted strings, quoted pairs, case and
// percent characters byte-for-byte. Also accept the SDK's short bare IDs
// (and their bracketed equivalents) without requiring an @domain.
func n1n2ContentID(raw string) (string, bool) {
	for i := range len(raw) {
		if (raw[i] < 32 && raw[i] != '\t') || raw[i] >= 127 {
			// MIME folding is unfolded by net/textproto before this function. Raw
			// CR/LF in a JSON reference or start parameter must never be accepted.
			return "", false
		}
	}
	p := n1n2IDParser{text: raw}
	if !p.cfws() {
		return "", false
	}
	bracketed := p.take('<')
	local, valid := p.sequence(false)
	if !valid {
		return "", false
	}
	id := local
	if p.take('@') {
		domain, ok := p.sequence(true)
		if !ok {
			return "", false
		}
		id += "@" + domain
	} else if strings.ContainsRune(local, '"') {
		// Only short atom/dot-atom IDs use the SDK compatibility exception.
		// A quoted local-part must be part of a complete addr-spec.
		return "", false
	}
	if bracketed && !p.take('>') {
		return "", false
	}
	if !p.cfws() || p.pos != len(raw) {
		return "", false
	}
	return id, true
}

type n1n2IDParser struct {
	text string
	pos  int
	bad  bool
}

// CFWS is legal only between lexical tokens. Parsing the grammar after
// skipping it prevents two atoms separated by whitespace from being merged.
func (p *n1n2IDParser) cfws() bool {
	if p.bad {
		return false
	}
	for p.pos < len(p.text) {
		switch p.text[p.pos] {
		case ' ', '\t':
			p.pos++
		case '(':
			depth := 1
			p.pos++
			for depth > 0 && p.pos < len(p.text) {
				ch := p.text[p.pos]
				p.pos++
				switch ch {
				case '\\':
					if p.pos == len(p.text) {
						p.bad = true
						return false
					}
					p.pos++
				case '(':
					depth++
				case ')':
					depth--
				}
			}
			if depth != 0 {
				p.bad = true
				return false
			}
		default:
			return true
		}
	}
	return true
}

func (p *n1n2IDParser) take(ch byte) bool {
	if !p.cfws() || p.pos == len(p.text) || p.text[p.pos] != ch {
		return false
	}
	p.pos++
	return true
}

func (p *n1n2IDParser) sequence(domain bool) (string, bool) {
	word, valid := p.word(domain)
	if !valid {
		return "", false
	}
	var result strings.Builder
	result.WriteString(word)
	for p.take('.') {
		next, ok := p.word(domain)
		if !ok {
			return "", false
		}
		result.WriteByte('.')
		result.WriteString(next)
	}
	return result.String(), true
}

func (p *n1n2IDParser) word(domain bool) (string, bool) {
	if !p.cfws() || p.pos == len(p.text) {
		return "", false
	}
	begin := p.pos
	ch := p.text[p.pos]
	if (!domain && ch == '"') || (domain && ch == '[') {
		end := byte('"')
		if domain {
			end = ']'
		}
		p.pos++
		for p.pos < len(p.text) {
			ch = p.text[p.pos]
			p.pos++
			if ch == end {
				return p.text[begin:p.pos], true
			}
			if ch == '\\' {
				if p.pos == len(p.text) {
					return "", false
				}
				p.pos++
			} else if domain && ch == '[' {
				return "", false
			}
		}
		return "", false
	}
	// RFC 822 atom: ASCII excluding SPACE, controls, and specials.
	for p.pos < len(p.text) && p.text[p.pos] > 32 &&
		!strings.ContainsRune("()<>@,;:\\\".[]", rune(p.text[p.pos])) {
		p.pos++
	}
	return p.text[begin:p.pos], p.pos > begin
}

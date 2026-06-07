package scanner

type BaseRule struct {
	IDVal       string
	NameVal     string
	Sev         Severity
	Cat         string
	DescVal     string
	RemediateVal string
	MatchFn     func(resource map[string]interface{}) *Finding
}

func (r *BaseRule) ID() string                     { return r.IDVal }
func (r *BaseRule) Name() string                   { return r.NameVal }
func (r *BaseRule) Severity() Severity              { return r.Sev }
func (r *BaseRule) Category() string                { return r.Cat }
func (r *BaseRule) Description() string             { return r.DescVal }
func (r *BaseRule) Remediate() string               { return r.RemediateVal }
func (r *BaseRule) Match(resource map[string]interface{}, path string) *Finding {
	f := r.MatchFn(resource)
	if f != nil {
		f.File = path
		if f.Remediate == "" {
			f.Remediate = r.RemediateVal
		}
	}
	return f
}

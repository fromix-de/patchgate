package web

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/i18n"
	"github.com/fromix-de/libgate/systemdoc"
	"github.com/fromix-de/patchgate/internal/report"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

// documentation describes the function of patchGate for the system
// documentation: the proxy, TLS inspection, the approvals in force and the
// assignment to IT-Grundschutz.
func (s *Server) documentation(r *http.Request, t i18n.Translator) (systemdoc.Contribution, error) {
	var c systemdoc.Contribution
	data, err := report.Build(r.Context(), s.store.Q(), s.Now())
	if err != nil {
		return c, err
	}
	if c.Baseline, err = report.Baseline(); err != nil {
		return c, err
	}
	values, base, inspection := s.live.Values(), s.live.Base(), s.tlsState()
	var status tlscert.Status
	if s.certs != nil {
		if status, err = s.certs.Status(r.Context()); err != nil {
			c.Gaps = append(c.Gaps, t.T("report.inspection_ca")+": "+err.Error())
		}
	}
	policy, err := s.store.Q().LoadPolicy(r.Context(), s.Now())
	if err != nil {
		return c, err
	}
	target := squidconf.Outgoing(policy, values.Proxy.Parent)
	outgoing := target.Ports
	if len(target.Hosts) > 0 {
		outgoing += " (" + strings.Join(target.Hosts, ", ") + ")"
	}
	if outgoing == "" {
		outgoing = t.T("report.none")
	}
	if text := s.applier.Firewall.Problem(); text != "" {
		c.Gaps = append(c.Gaps, t.T("ports.firewall_error", text))
	}
	c.Parts = []systemdoc.Part{{Chapter: systemdoc.Function, Write: func(w *systemdoc.Writer) {
		w.Topic(t.T("report.function"), "")
		w.Text(t.T("report.function_text"))

		parent := t.T("report.parent_none")
		if p := values.Proxy.Parent; p.Address != "" {
			parent = net.JoinHostPort(p.Address, strconv.Itoa(p.Port))
			if p.Username != "" {
				parent += ", " + t.T("report.parent_auth")
			}
			if len(p.Direct) > 0 {
				parent += "\n" + t.T("report.parent_direct") + ": " + strings.Join(p.Direct, ", ")
			}
		}
		errorPage := t.T("report.none")
		if p := values.Proxy.ErrorPage; p.Organization != "" || p.Contact != "" {
			errorPage = strings.Trim(p.Organization+"\n"+p.Contact, "\n")
		}
		w.Topic(t.T("report.proxy"), "")
		w.Details([][2]string{
			{t.T("report.proxy_listen"), values.Proxy.Listen},
			{t.T("report.parent"), parent},
			{t.T("report.errorpage"), errorPage},
			{t.T("report.outgoing_ports"), outgoing},
			{t.T("report.identity"), t.T("report.identity_text")},
		})

		active := t.T("report.tls_inactive")
		if inspection.Active {
			active = t.T("report.tls_active")
		}
		w.Topic(t.T("report.inspection"), "")
		w.Details([][2]string{{t.T("report.tls"), active}})
		if certificate := status.Mode(values.TLS.Mode).Cert; certificate != nil {
			w.Subheading(t.T("report.inspection_ca"))
			w.Details([][2]string{
				{t.T("report.ca_subject"), certificate.Subject},
				{t.T("report.ca_issuer"), certificate.Issuer},
				{t.T("report.ca_valid"), w.DateTime(certificate.NotBefore) + " – " + w.DateTime(certificate.NotAfter)},
				{t.T("report.ca_key"), certificate.KeyType},
				{t.T("report.ca_fingerprint"), certificate.Fingerprint},
			})
		} else {
			w.Details([][2]string{{t.T("report.inspection_ca"), t.T("report.ca_none")}})
		}

		var indicators []string
		a := values.Anomalies
		for _, i := range []struct {
			key string
			on  bool
		}{{"block_spike", a.BlockSpike.Enabled}, {"fan_out", a.FanOut.Enabled}, {"ip_destinations", a.IPTargets.Enabled},
			{"unusual_hour", a.UnusualHour.Enabled}, {"denied_ports", a.DeniedPorts.Enabled}, {"silent_hosts", a.SilentHosts.Enabled}} {
			if i.on {
				indicators = append(indicators, t.T("anomaly."+i.key+".title"))
			}
		}
		if indicators == nil {
			indicators = []string{t.T("report.none")}
		}
		w.Topic(t.T("report.privacy"), "")
		w.Text(t.T("report.privacy_text"))
		w.Details([][2]string{
			{t.T("report.access_log"), t.T("report.access_log_text", base.Squid.AccessLog)},
			{t.T("report.indicators"), strings.Join(indicators, ", ")},
		})
		report.Write(w, data)
	}}}
	return c, nil
}

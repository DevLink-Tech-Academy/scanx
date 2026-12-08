package fixtures

import (
	"net/http"
	"net/smtp"
)

func reset(r *http.Request) {
	body := []byte("Reset: https://" + r.Host + "/reset?t=abc")
	smtp.SendMail("smtp:25", nil, "noreply@example.com", []string{"u@example.com"}, body) // expect-finding: go.host-header-injection  covers: net/smtp
}

// Hardened: configured base URL.
func resetSafe(base string) {
	smtp.SendMail("smtp:25", nil, "noreply@example.com", []string{"u@example.com"}, []byte("Reset: "+base))
}

// Depth parity phase 2: gomail message body built from the Host header.
func resetGomail(r *http.Request, d *gomail.Dialer) {
	link := "https://" + r.Host + "/reset?t=abc"
	m := gomail.NewMessage()
	m.SetBody("text/html", "<a href=\""+link+"\">Reset</a>") // expect-finding: go.host-header-injection  covers: gomail
	m.AddAlternative("text/plain", "Reset: "+link)          // expect-finding: go.host-header-injection
	d.DialAndSend(m)
}

// Hardened: configured base URL; a resty request body is not an email.
func resetGomailSafe(r *http.Request, base string, client *resty.Client) {
	m := gomail.NewMessage()
	m.SetBody("text/html", "<a href=\""+base+"/reset\">Reset</a>")
	client.R().SetBody(r.Host)
}

package logit

import (
	"log"
	"strings"

	"github.com/penguinpowernz/scanban/pkg/scan"
)

func New() *Logger {
	return &Logger{}
}

type Logger struct {
}

func (l *Logger) Handle(c *scan.Context) {
	if !c.OK() {
		return
	}

	// data, err := json.Marshal(c)
	// if err != nil {
	// 	log.Println("Logger: ", err)
	// 	return
	// }

	// log.Println(string(data))
	release := "never"
	if c.UnbanScheduled {
		release = c.UnbanAt.Format("2006-01-02T15:04")
	}
	log.Printf("actioned=%t scan=%-16s source=%-20s ip=%-20s actions=%-20s release=%s", c.Actioned, c.Scan, c.Filename, c.IP, strings.Join(c.Actions, ","), release)
}

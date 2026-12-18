package vulndb

import (
	"encoding/csv"
	"io"
	"io/fs"
	"math"
	"strconv"
)

type KEV struct{ DateAdded, DueDate, Ransomware string }

// https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
func LoadKEV(r io.Reader) (map[string]KEV, error) {
	var feed struct {
		Vulnerabilities []struct{ CVEID, DateAdded, DueDate, KnownRansomwareCampaignUse string }
	}
	if err := decode(r, &feed); err != nil {
		return nil, err
	}
	if feed.Vulnerabilities == nil {
		return nil, fs.ErrInvalid
	}
	m := make(map[string]KEV, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		if v.CVEID == "" {
			return nil, fs.ErrInvalid
		}
		m[v.CVEID] = KEV{v.DateAdded, v.DueDate, v.KnownRansomwareCampaignUse}
	}
	return m, nil
}

// https://www.first.org/epss/data documents the daily CSV and model comment.
func LoadEPSS(r io.Reader) (map[string]float64, error) {
	c := csv.NewReader(r)
	c.Comment = '#'
	c.ReuseRecord = true
	header, err := c.Read()
	if err != nil {
		return nil, err
	}
	if len(header) < 2 || header[0] != "cve" || header[1] != "epss" {
		return nil, fs.ErrInvalid
	}
	m := make(map[string]float64)
	for {
		row, err := c.Read()
		if err == io.EOF {
			return m, nil
		}
		if err != nil {
			return nil, err
		}
		score, err := strconv.ParseFloat(row[1], 64)
		if err != nil || math.IsNaN(score) || score < 0 || score > 1 || row[0] == "" {
			return nil, fs.ErrInvalid
		}
		m[row[0]] = score
	}
}

package database

import "testing"

func TestUnboundedPageInfoNeedsNoProbe(t *testing.T) {
	for _, tt := range []struct {
		name  string
		page  Page
		empty bool
		more  bool
		want  PageInfo
	}{
		{"first with more", Page{}, false, true, PageInfo{HasNextPage: true}},
		{"first without more", Page{}, false, false, PageInfo{}},
		{"last with more", Page{Direction: PageBackward}, false, true, PageInfo{HasPreviousPage: true}},
		{"last without more", Page{Direction: PageBackward}, false, false, PageInfo{}},
		{"empty first", Page{}, true, false, PageInfo{}},
		{"empty last", Page{Direction: PageBackward}, true, false, PageInfo{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var edge []any
			if !tt.empty {
				edge = []any{4, "CVE-00005"}
			}
			info, err := keysetPageInfo(t.Context(), nil, "", nil,
				keysetOrder{{column: "severity", desc: true}, {column: "id"}},
				tt.page, edge, tt.empty, tt.more)
			if err != nil || info != tt.want {
				t.Fatalf("PageInfo = %+v, %v; want %+v", info, err, tt.want)
			}
		})
	}
}

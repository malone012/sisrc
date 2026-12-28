package assetintel

import (
	"sort"
	"strings"
)

func NormalizeTokens(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		t := strings.ToLower(strings.TrimSpace(s))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

func Intersect(lists [][]string) []string {
	if len(lists) == 0 {
		return nil
	}
	norm := make([][]string, len(lists))
	for i, l := range lists {
		norm[i] = NormalizeTokens(l)
	}
	out := make([]string, 0, len(norm[0]))
	for _, item := range norm[0] {
		ok := true
		for _, other := range norm[1:] {
			found := false
			for _, v := range other {
				if v == item {
					found = true
					break
				}
			}
			if !found {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, item)
		}
	}
	return out
}

func Majority(lists [][]string, quorum int) []string {
	if len(lists) == 0 {
		return nil
	}
	if quorum < 1 {
		quorum = 1
	}
	count := map[string]int{}
	first := map[string]int{}
	seq := 0
	for _, l := range lists {
		for _, v := range NormalizeTokens(l) {
			if _, ok := first[v]; !ok {
				first[v] = seq
				seq++
			}
			count[v]++
		}
	}
	out := make([]string, 0, len(count))
	for v, c := range count {
		if c >= quorum {
			out = append(out, v)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if count[out[i]] != count[out[j]] {
			return count[out[i]] > count[out[j]]
		}
		return first[out[i]] < first[out[j]]
	})
	return out
}

func Agreement(lists [][]string) float64 {
	norm := make([][]string, 0, len(lists))
	for _, l := range lists {
		n := NormalizeTokens(l)
		if len(n) > 0 {
			norm = append(norm, n)
		}
	}
	if len(norm) < 2 {
		return 1
	}
	total := 0.0
	pairs := 0
	for i := 0; i < len(norm); i++ {
		for j := i + 1; j < len(norm); j++ {
			total += jaccard(norm[i], norm[j])
			pairs++
		}
	}
	if pairs == 0 {
		return 1
	}
	return total / float64(pairs)
}

func jaccard(a, b []string) float64 {
	setA := make(map[string]bool, len(a))
	for _, v := range a {
		setA[v] = true
	}
	setB := make(map[string]bool, len(b))
	for _, v := range b {
		setB[v] = true
	}
	inter := 0
	for v := range setA {
		if setB[v] {
			inter++
		}
	}
	union := len(setA) + len(setB) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

type ConsensusReport struct {
	Agreed    []string
	Agreement float64
	Voters    int
	Empty     bool
}

func BuildConsensus(lists [][]string) ConsensusReport {
	rep := ConsensusReport{}
	for _, l := range lists {
		if len(NormalizeTokens(l)) > 0 {
			rep.Voters++
		}
	}
	if rep.Voters == 0 {
		rep.Empty = true
		return rep
	}
	rep.Agreement = Agreement(lists)
	if rep.Voters == 1 {
		rep.Agreed = NormalizeTokens(lists[0])
		return rep
	}
	if rep.Voters >= 3 && rep.Agreement >= 0.5 {
		rep.Agreed = Intersect(lists)
		if len(rep.Agreed) > 0 {
			return rep
		}
	}
	rep.Agreed = Majority(lists, rep.Voters/2+1)
	if len(rep.Agreed) == 0 {
		rep.Agreed = Majority(lists, 1)
	}
	return rep
}

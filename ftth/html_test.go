package ftth

import (
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func TestWalkPreservesPreorderAndSubtreeSkip(t *testing.T) {
	t.Parallel()
	root := testElement("root")
	first := testElement("first")
	first.AppendChild(testElement("first-child"))
	skipped := testElement("skip")
	skipped.AppendChild(testElement("must-not-visit"))
	last := testElement("last")
	root.AppendChild(first)
	root.AppendChild(skipped)
	root.AppendChild(last)

	var visited []string
	walk(root, func(node *html.Node) bool {
		visited = append(visited, node.Data)
		return node.Data != "skip"
	})
	if got, want := strings.Join(visited, ","), "root,first,first-child,skip,last"; got != want {
		t.Fatalf("visit order = %q, want %q", got, want)
	}
}

func TestWalkHandlesDeepUntrustedTreeIteratively(t *testing.T) {
	t.Parallel()
	const depth = 100_000
	root := testElement("level-0")
	current := root
	for level := 1; level <= depth; level++ {
		child := testElement("div")
		current.AppendChild(child)
		current = child
	}
	deepest := current

	visited := 0
	var last *html.Node
	walk(root, func(node *html.Node) bool {
		visited++
		last = node
		return true
	})
	if visited != depth+1 {
		t.Fatalf("visited %d nodes, want %d", visited, depth+1)
	}
	if last != deepest {
		t.Fatal("walk did not finish at the deepest node")
	}
}

func testElement(name string) *html.Node {
	return &html.Node{Type: html.ElementNode, Data: name}
}

// SPDX-License-Identifier: MIT

//! A VMM's device tree, hostile: parsing returns, a tree it accepts walks to its end, every
//! node is found again by its path, and written back out it parses to the same nodes and
//! properties.

#![no_main]

use cardea_fdt::{Builder, Fdt, parse};
use libfuzzer_sys::fuzz_target;

type Walk<'a> = Vec<(usize, &'a str, Vec<(&'a str, &'a [u8])>)>;

fn walk<'a>(fdt: &Fdt<'a>) -> Walk<'a> {
    fdt.nodes()
        .map(|n| {
            let _ = n.compatible().count();
            let _ = n.reg().count();
            let _ = n.str_property("compatible");
            let props = n.properties().map(|p| (p.name, p.value)).collect();
            (n.depth(), n.name(), props)
        })
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let Ok(fdt) = parse(data) else {
        return;
    };
    let nodes = walk(&fdt);
    assert!(nodes.first().is_some_and(|n| n.0 == 0));

    // Each node is found by its path, where the names make one.
    let mut path: Vec<&str> = Vec::new();
    for (depth, name, _) in &nodes {
        path.truncate(depth.saturating_sub(1));
        if *depth > 0 {
            path.push(name);
        }
        if path.iter().all(|c| !c.is_empty() && !c.contains('/')) {
            let p = format!("/{}", path.join("/"));
            let found = fdt.find_node(&p).expect("a node's own path finds a node");
            assert_eq!(found.depth(), *depth, "{p}");
        }
    }

    let mut b = Builder::new();
    let mut open = 0;
    for (depth, name, props) in &nodes {
        while open > *depth {
            b.end_node();
            open -= 1;
        }
        b.begin_node(name);
        open += 1;
        for (pname, value) in props {
            b.property(pname, value);
        }
    }
    while open > 0 {
        b.end_node();
        open -= 1;
    }
    let again = b.finish();
    let rebuilt = parse(&again).expect("a tree written from a parsed one parses");
    assert_eq!(walk(&rebuilt), nodes);
});

"""Posiciones del árbol de la entrada saneada. No buscar coincidencias en el texto ni evaluar expresiones."""

from collections import Counter

import yaml
from lark import Tree


def line_for(lines, path):
    """Si falta una propiedad o la expresión es opaca, usar el contenedor más próximo."""
    while path and path not in lines:
        path = path[:-1]
    return lines.get(path)


def _yaml_fields(node, lines, path=()):
    if isinstance(node, yaml.MappingNode):
        for key, child in node.value:
            field = (*path, key.value)
            lines[field] = key.start_mark.line + 1
            _yaml_fields(child, lines, field)
    elif isinstance(node, yaml.SequenceNode):
        for i, child in enumerate(node.value):
            field = (*path, i)
            lines[field] = child.start_mark.line + 1
            _yaml_fields(child, lines, field)


def yaml_locations(root):
    sections = {key.value: node for key, node in root.value}
    defaults = {}
    if "Globals" in sections:
        for key, node in sections["Globals"].value:
            if key.value == "Function":
                _yaml_fields(node, defaults)
    for name, resource in sections["Resources"].value:
        fields = {key.value: node for key, node in resource.value}
        lines = {(): name.start_mark.line + 1}
        if "Properties" in fields:
            _yaml_fields(fields["Properties"], lines)
        if fields["Type"].value == "AWS::Serverless::Function":
            explicit = {path[0] for path in lines if path}
            for path, line in defaults.items():
                if path[0] not in explicit:
                    lines[path] = line
        yield lines


def _children(node, kind):
    return [child for child in node.children if isinstance(child, Tree) and child.data == kind]


def _hcl_fields(node, lines, path=()):
    if not isinstance(node, Tree):
        return
    if node.data == "body":
        counts = Counter()
        for child in node.children:
            if not isinstance(child, Tree) or child.data not in ("attribute", "block"):
                continue
            key = str(child.children[0].children[0])
            field = (*path, key)
            if child.data == "block":
                field = (*field, counts[key])
                counts[key] += 1
            lines[field] = child.meta.line
            _hcl_fields(child.children[-1], lines, field)
    elif node.data == "object":
        for entry in _children(node, "object_elem"):
            key = entry.children[0].children[0]
            if not isinstance(key, Tree):
                continue
            if key.data == "identifier":
                name = str(key.children[0])
            elif key.data == "string" and len(key.children) == 1:
                name = str(key.children[0].children[0])
            else:
                continue
            field = (*path, name)
            lines[field] = entry.meta.line
            _hcl_fields(entry.children[-1], lines, field)
    elif node.data == "tuple":
        # Una expresión condicional ocupa una posición aunque no se evalúe.
        elements = (c for c in node.children if isinstance(c, Tree) and c.data != "new_line_or_comment")
        for i, child in enumerate(elements):
            lines[(*path, i)] = child.meta.line
            _hcl_fields(child, lines, (*path, i))
    elif node.data == "function_call" and str(node.children[0].children[0]) == "jsonencode":
        for args in _children(node, "arguments"):
            for arg in _children(args, "expr_term"):
                _hcl_fields(arg, lines, path)
    elif node.data == "expr_term":
        for child in node.children:
            if isinstance(child, Tree):
                _hcl_fields(child, lines, path)


def hcl_locations(tree):
    for block in _children(tree.children[0], "block"):
        if str(block.children[0].children[0]) == "resource":
            lines = {(): block.meta.line}
            _hcl_fields(block.children[-1], lines)
            yield lines

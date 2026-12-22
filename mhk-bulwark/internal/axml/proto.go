package axml

import (
	"encoding/binary"
	"slices"
)

// Field numbers follow aapt2's Resources.proto.

// ParseProto decodes the protobuf XML that app bundles store.
func ParseProto(data []byte) (*Node, error) {
	var b builder
	if err := protoNode(&b, data); err != nil {
		return nil, err
	}
	return b.finish()
}

func protoNode(b *builder, node []byte) error {
	return protoFields(node, func(field uint64, body []byte) error {
		switch field {
		case 1: // element
			return protoElement(b, body)
		case 2: // text
			return b.text(string(body))
		}
		return nil
	})
}

func protoElement(b *builder, element []byte) error {
	n := &Node{}
	err := protoFields(element, func(field uint64, body []byte) error {
		switch field {
		case 3:
			n.Name = string(body)
		case 4:
			var namespace, name, value string
			err := protoFields(body, func(field uint64, body []byte) error {
				switch field {
				case 1:
					namespace = string(body)
				case 2:
					name = string(body)
				case 3:
					value = string(body)
				}
				return nil
			})
			n.setAttr(namespace, name, value)
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := b.start(n); err != nil { // also limits the recursion depth
		return err
	}
	err = protoFields(element, func(field uint64, body []byte) error {
		if field == 5 {
			return protoNode(b, body)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return b.end()
}

// ProtoFilePaths is FilePaths for the resources.pb of an app bundle module,
// where a resource is found by its type and entry name.
func ProtoFilePaths(table []byte, typeName, entryName string) (paths []string, unresolved bool, err error) {
	value := func(configValue []byte) error {
		path := ""
		// value, item, file reference, path
		err := protoPath(configValue, []uint64{2, 4, 5, 1}, func(body []byte) error {
			path = string(body)
			return nil
		})
		switch {
		case err != nil:
			return err
		case path == "":
			unresolved = true
		case !slices.Contains(paths, path):
			if len(paths) == maxPaths {
				return ErrMalformed
			}
			paths = append(paths, path)
		}
		return nil
	}
	named := func(message []byte, want string, field uint64, visit func([]byte) error) error {
		name := ""
		err := protoPath(message, []uint64{2}, func(body []byte) error {
			name = string(body)
			return nil
		})
		if err != nil || name != want {
			return err
		}
		return protoPath(message, []uint64{field}, visit)
	}
	// package, type, entry, config value
	err = protoPath(table, []uint64{2, 3}, func(resourceType []byte) error {
		return named(resourceType, typeName, 3, func(entry []byte) error {
			return named(entry, entryName, 6, value)
		})
	})
	if err != nil {
		return nil, false, err
	}
	return paths, unresolved, nil
}

// protoPath visits every value reached by following the given field numbers.
func protoPath(message []byte, path []uint64, visit func([]byte) error) error {
	return protoFields(message, func(field uint64, body []byte) error {
		if field != path[0] {
			return nil
		}
		if len(path) == 1 {
			return visit(body)
		}
		return protoPath(body, path[1:], visit)
	})
}

// protoFields visits the length-delimited fields of a message and skips the
// scalar ones.
func protoFields(message []byte, visit func(field uint64, body []byte) error) error {
	for len(message) > 0 {
		key, n := binary.Uvarint(message)
		if n <= 0 || key>>3 == 0 {
			return ErrMalformed
		}
		message = message[n:]
		size := uint64(0)
		switch key & 7 {
		case 0:
			if _, n = binary.Uvarint(message); n <= 0 {
				return ErrMalformed
			}
			size = uint64(n)
		case 1:
			size = 8
		case 2:
			if size, n = binary.Uvarint(message); n <= 0 {
				return ErrMalformed
			}
			message = message[n:]
		case 5:
			size = 4
		default:
			return ErrMalformed
		}
		if size > uint64(len(message)) {
			return ErrMalformed
		}
		if key&7 == 2 {
			if err := visit(key>>3, message[:size]); err != nil {
				return err
			}
		}
		message = message[size:]
	}
	return nil
}

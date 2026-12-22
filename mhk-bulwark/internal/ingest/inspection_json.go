package ingest

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"strings"
)

const androidManifestEvidenceVersion = 1

type inspectionJSON Inspection

type persistedManifestEvidence struct {
	XML             []byte `json:"xml"`
	SourcePath      string `json:"source_path"`
	ContainerPath   string `json:"container_path,omitempty"`
	ContainerSHA256 string `json:"container_sha256,omitempty"`
	SplitID         string `json:"split_id,omitempty"`
	Module          string `json:"module,omitempty"`
}

type persistedInspection struct {
	*inspectionJSON
	ManifestEvidenceVersion int                         `json:"android_manifest_evidence_version,omitempty"`
	AndroidManifests        []persistedManifestEvidence `json:"android_manifests,omitempty"`
}

// MarshalJSON persists the private validated manifest evidence without making
// its mutable byte buffer or provenance fields public on AndroidManifestEvidence.
func (i Inspection) MarshalJSON() ([]byte, error) {
	evidence, err := encodeManifestEvidence(i.androidManifests)
	if err != nil {
		return nil, err
	}
	return json.Marshal(persistedInspection{
		inspectionJSON:          (*inspectionJSON)(&i),
		ManifestEvidenceVersion: androidManifestEvidenceVersion,
		AndroidManifests:        evidence,
	})
}

// UnmarshalJSON restores current records and remains compatible with records
// written before manifest evidence persistence. Legacy records retain no
// manifests and are analyzed as incomplete rather than silently re-inspected.
func (i *Inspection) UnmarshalJSON(data []byte) error {
	i.androidManifests = nil
	var document persistedInspection
	document.inspectionJSON = (*inspectionJSON)(i)
	if err := json.Unmarshal(data, &document); err != nil {
		return err
	}
	if document.ManifestEvidenceVersion == 0 {
		if len(document.AndroidManifests) != 0 {
			return errors.New("persisted Android manifest evidence lacks a version")
		}
		return nil
	}
	if document.ManifestEvidenceVersion != androidManifestEvidenceVersion {
		return errors.New("unsupported persisted Android manifest evidence version")
	}
	evidence, err := decodeManifestEvidence(document.AndroidManifests)
	if err != nil {
		return err
	}
	i.androidManifests = evidence
	return nil
}

func encodeManifestEvidence(evidence []AndroidManifestEvidence) ([]persistedManifestEvidence, error) {
	if len(evidence) > MaxFiles {
		return nil, errors.New("too many Android manifest evidence entries")
	}
	out := make([]persistedManifestEvidence, 0, len(evidence))
	for _, item := range evidence {
		if err := validatePersistedManifestEvidence(item.xml, item.sourcePath, item.containerPath, item.containerSHA256, item.splitID, item.module); err != nil {
			return nil, err
		}
		out = append(out, persistedManifestEvidence{
			XML: item.xml, SourcePath: item.sourcePath,
			ContainerPath: item.containerPath, ContainerSHA256: item.containerSHA256,
			SplitID: item.splitID, Module: item.module,
		})
	}
	return out, nil
}

func decodeManifestEvidence(evidence []persistedManifestEvidence) ([]AndroidManifestEvidence, error) {
	if len(evidence) > MaxFiles {
		return nil, errors.New("too many Android manifest evidence entries")
	}
	out := make([]AndroidManifestEvidence, 0, len(evidence))
	for _, item := range evidence {
		if err := validatePersistedManifestEvidence(item.XML, item.SourcePath, item.ContainerPath, item.ContainerSHA256, item.SplitID, item.Module); err != nil {
			return nil, err
		}
		out = append(out, AndroidManifestEvidence{
			xml: item.XML, sourcePath: item.SourcePath,
			containerPath: item.ContainerPath, containerSHA256: item.ContainerSHA256,
			splitID: item.SplitID, module: item.Module,
		})
	}
	return out, nil
}

func validatePersistedManifestEvidence(xmlData []byte, sourcePath, containerPath, containerSHA256, splitID, module string) error {
	if len(xmlData) == 0 ||
		!validPersistedRelativePath(sourcePath) ||
		containerPath != "" && !validPersistedRelativePath(containerPath) ||
		containerSHA256 != "" && !validPersistedSHA256(containerSHA256) ||
		splitID != "" && !validManifestSplitID(splitID) ||
		module != "" && !validManifestSplitID(module) {
		return errors.New("invalid persisted Android manifest evidence metadata")
	}
	if err := validateAndroidManifestXML(xmlData); err != nil {
		return errors.New("invalid persisted Android manifest XML")
	}
	return nil
}

func validPersistedRelativePath(value string) bool {
	if value == "" || strings.ContainsRune(value, '\\') || strings.ContainsRune(value, 0) || path.IsAbs(value) {
		return false
	}
	clean := path.Clean(value)
	return clean == value && clean != "." && clean != ".." && !strings.HasPrefix(clean, "../")
}

func validPersistedSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

#!/usr/bin/env python3
"""
Extract JSON trace data from MinIO xl.meta files.

MinIO stores objects as directories with xl.meta files containing the actual data.
This script extracts the JSON data from these files.
"""

import os
import sys
import json
import re
import subprocess
from pathlib import Path

def extract_json_from_xl_meta(xl_meta_path):
    """Extract JSON data from a MinIO xl.meta file."""
    try:
        with open(xl_meta_path, 'rb') as f:
            content = f.read()
        
        # Convert to string, handling non-UTF8 bytes
        content_str = content.decode('utf-8', errors='ignore')
        
        # The cache writes version first. Decode just the embedded document,
        # leaving the rest of MinIO's binary metadata alone.
        decoder = json.JSONDecoder()
        for match in re.finditer(r'\{\s*"version"\s*:', content_str):
            try:
                doc, _ = decoder.raw_decode(content_str, match.start())
            except json.JSONDecodeError:
                continue
            if (doc.get("version") == 1 and isinstance(doc.get("nars"), dict)
                    and isinstance(doc.get("provenance"), list)):
                return doc

        print(f"Warning: No JSON found in {xl_meta_path}")
        return None
        
    except Exception as e:
        print(f"Error processing {xl_meta_path}: {e}")
        return None

def process_minio_traces(input_dir, output_dir):
    """Process all xl.meta files in the MinIO traces directory."""
    input_path = Path(input_dir)
    output_path = Path(output_dir)
    
    if not input_path.exists():
        print(f"Error: Input directory {input_dir} does not exist")
        sys.exit(1)
    
    output_path.mkdir(parents=True, exist_ok=True)
    
    processed = 0
    errors = 0
    
    # Process each directory in traces/
    for trace_dir in input_path.iterdir():
        if not trace_dir.is_dir():
            continue
            
        xl_meta_file = trace_dir / "xl.meta"
        if not xl_meta_file.exists():
            print(f"Warning: No xl.meta file in {trace_dir}")
            continue
        
        # Extract JSON from xl.meta
        json_data = extract_json_from_xl_meta(xl_meta_file)
        
        if json_data:
            # Save to output directory with the directory name as filename
            output_file = output_path / trace_dir.name
            
            # Use jq to format the JSON nicely
            json_str = json.dumps(json_data)
            result = subprocess.run(
                ['jq', '.'],
                input=json_str,
                capture_output=True,
                text=True,
                check=True
            )
            
            with open(output_file, 'w') as f:
                f.write(result.stdout)
                    
            print(f"Extracted: {trace_dir.name} -> {output_file}")
            processed += 1
        else:
            errors += 1
    
    print(f"\nProcessed: {processed} files")
    print(f"Errors: {errors} files")

def main():
    if len(sys.argv) != 3:
        print("Usage: extract_traces_from_minio.py <input_dir> <output_dir>")
        print("Example: extract_traces_from_minio.py result/data/binary-cache/laut/nix-ca-rdrv /tmp/extracted_traces")
        sys.exit(1)
    
    input_dir = sys.argv[1]
    output_dir = sys.argv[2]
    
    process_minio_traces(input_dir, output_dir)

if __name__ == "__main__":
    main()
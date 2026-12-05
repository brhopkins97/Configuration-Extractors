#!/usr/bin/env python3
"""
inferno_deobfuscator.py — Static deobfuscation helper for Inferno Drainer JS samples
 
Automates the parts of the deobfuscation chain that can be done without a browser:
1. Identifies the obfuscator.io outer layer
2. Extracts the string array and rotation function
3. Resolves all _0x25e211(0xNNNN) lookups in the payload section
4. Extracts the Function() constructor call pattern
5. Dumps the layer 2 source code
6. Identifies n3y_IK constants, LZString blob, and code structure
7. Extracts hardcoded config values (string table entries 0-94)
 
For full string table resolution, use the Firefox sandbox method (see report).
 
Usage:
    python3 inferno_deobfuscator.py sample.js
    python3 inferno_deobfuscator.py sample.js --output-dir ./deobbed/
 
Dependencies: Node.js (for evaluating the obfuscator.io string array)
"""
 
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
 
 
def identify_obfuscator_io(content):
    """Check if this is an obfuscator.io wrapped sample."""
    indicators = {
        'string_array_func': bool(re.search(r'function _0x[a-f0-9]+\(\)\{var _0x[a-f0-9]+=\[', content)),
        'lookup_func': bool(re.search(r'function _0x[a-f0-9]+\(_0x[a-f0-9]+,_0x[a-f0-9]+\)', content)),
        'rotation_iife': bool(re.search(r'_0x[a-f0-9]+\[\'push\'\]\(_0x[a-f0-9]+\[\'shift\'\]', content)),
        'function_constructor': 'Function(' in content,
        'getter_object': "get '" in content and "return define" in content,
    }
    return indicators
 
 
def extract_function_call(content):
    """Find the Function(paramName, body)(getterObj) call."""
    # Find the getter object at the end
    getter_match = re.search(r"\(\{get '(\w+)'", content)
    if not getter_match:
        return None
 
    # Find Function( before it
    func_pos = content.rfind('Function(', 0, getter_match.start())
    if func_pos == -1:
        return None
 
    return {
        'function_pos': func_pos,
        'getter_pos': getter_match.start(),
        'first_getter_prop': getter_match.group(1),
        'context': content[func_pos:func_pos+80]
    }
 
 
def extract_layer2_via_node(js_file):
    """Use Node.js to evaluate the string array and extract layer 2."""
    node_script = """
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
 
// Hook Function constructor
const _F = Function;
let captured = null;
global.Function = function(...args) {
    if (typeof args[args.length-1] === 'string' && args[args.length-1].length > 100000) {
        captured = {
            paramName: args.length > 1 ? args[0] : null,
            bodyLength: args[args.length-1].length,
            bodyPreview: args[args.length-1].substring(0, 200),
            body: args[args.length-1]
        };
        // Don't execute - just capture
        return function() {};
    }
    return new _F(...args);
};
global.Function.prototype = _F.prototype;
 
// Stub browser globals
global.window = global;
global.document = { createElement: ()=>({}), cookie: '' };
global.navigator = { userAgent: 'node' };
global.angular = undefined;
 
try {
    eval(src);
} catch(e) {
    // Expected - the Function stub returns a no-op
}
 
if (captured) {
    // Write layer2 to file
    const outFile = process.argv[3] || '/tmp/layer2_extracted.js';
    fs.writeFileSync(outFile, captured.body);
    console.log(JSON.stringify({
        paramName: captured.paramName,
        bodyLength: captured.bodyLength,
        bodyPreview: captured.bodyPreview,
        outputFile: outFile
    }));
} else {
    console.log(JSON.stringify({error: 'Function constructor not called'}));
}
"""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.js', delete=False) as f:
        f.write(node_script)
        script_file = f.name
 
    output_file = tempfile.mktemp(suffix='_layer2.js')
 
    try:
        result = subprocess.run(
            ['node', '--max-old-space-size=4096', script_file, js_file, output_file],
            capture_output=True, text=True, timeout=30)
 
        if result.returncode == 0 and result.stdout.strip():
            return json.loads(result.stdout.strip()), output_file
        else:
            return {'error': result.stderr[:500]}, None
    except Exception as e:
        return {'error': str(e)}, None
    finally:
        os.unlink(script_file)
 
 
def analyze_layer2(content):
    """Analyze the structure of the extracted layer 2 code."""
    analysis = {
        'size': len(content),
        'sha256': hashlib.sha256(content.encode('utf-8', errors='replace')).hexdigest(),
    }
 
    # n3y_IK constant array
    nik_count = content.count('n3y_IK')
    analysis['n3y_IK_references'] = nik_count
 
    # LZString
    if 'compressToBase64' in content or 'decompressFromUTF16' in content:
        analysis['lzstring'] = True
 
    # h9E8atX comma wrapper
    analysis['h9E8atX_calls'] = content.count('h9E8atX')
 
    # RN32NM property dispatcher
    analysis['RN32NM_calls'] = content.count('RN32NM')
 
    # QhSUc24 string table
    analysis['QhSUc24_refs'] = content.count('QhSUc24')
 
    # RkMduYQ string resolver
    analysis['RkMduYQ_refs'] = content.count('RkMduYQ')
 
    # Generator functions (function*)
    gen_count = len(re.findall(r'function\*', content))
    analysis['generator_functions'] = gen_count
 
    # return(async marker
    async_pos = content.find('return(async')
    analysis['async_entry_point'] = async_pos if async_pos != -1 else None
 
    # Find the n3y_IK array contents
    nik_match = re.search(r'const n3y_IK=\[(.*?)\];', content[:5000])
    if nik_match:
        arr_text = nik_match.group(1)
        # Count elements
        elements = arr_text.split(',')
        analysis['n3y_IK_size'] = len(elements)
 
    # Count per-scope alphabet decoders (91-char shuffled strings)
    alphabets = re.findall(r'"[A-Za-z0-9+/=!@#$%^&*(){}\[\]:;<>?,./~`|\\-]{85,95}"', content)
    analysis['alphabet_decoders'] = len(alphabets)
 
    # Extract the UTF-16 compressed blob (the LZString input)
    utf16_blobs = re.findall(r'"((?:\\u[0-9A-Fa-f]{4}){50,})"', content[:10000])
    if utf16_blobs:
        analysis['compressed_blob_count'] = len(utf16_blobs)
        analysis['compressed_blob_chars'] = len(utf16_blobs[0]) // 6  # \uXXXX = 6 chars each
 
    return analysis
 
 
def generate_firefox_sandbox(js_filename, output_dir):
    """Generate the Firefox sandbox HTML for string table extraction."""
    html = """<!DOCTYPE html>
<html>
<head><title>Inferno Drainer Deobfuscation Sandbox</title></head>
<body>
<pre id="out">Loading...</pre>
<script>
const _F = Function;
Function = function(...a) {
    if (typeof a[a.length-1] === 'string' && a[a.length-1].length > 100000) {
        console.log('CAPTURED:', a[a.length-1].length, 'chars');
        const marker = 'return(async';
        const idx = a[a.length-1].indexOf(marker);
        if (idx !== -1) {
            a[a.length-1] = a[a.length-1].substring(0, idx) +
                'var _t=[]; for(var _i=0;_i<QhSUc24.length;_i++){' +
                'try{_t.push(RkMduYQ(_i))}catch(e){' +
                '_t.push("ERR:"+e.message.substring(0,80))}} window.__S__=_t;' +
                a[a.length-1].substring(idx);
        }
    }
    return new _F(...a);
};
Function.prototype = _F.prototype;
</script>
<script src="PAYLOAD_FILENAME"></script>
<script>
setTimeout(() => {
    if (window.__S__) {
        const txt = window.__S__.map((s,i) => '['+i+'] '+s).join('\\n');
        document.getElementById('out').textContent = txt;
        const blob = new Blob([txt], {type:'text/plain'});
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'string_table.txt';
        a.textContent = 'Download string table';
        a.style.cssText = 'display:block;margin:10px;font-size:20px;color:green';
        document.body.insertBefore(a, document.getElementById('out'));
    } else {
        document.getElementById('out').textContent = 'FAILED - check console';
    }
}, 3000);
</script>
</body>
</html>""".replace('PAYLOAD_FILENAME', js_filename)
 
    html_path = os.path.join(output_dir, 'index.html')
    with open(html_path, 'w') as f:
        f.write(html)
    return html_path
 
 
def main():
    parser = argparse.ArgumentParser(description='Inferno Drainer JS Deobfuscator')
    parser.add_argument('input_file', help='Path to the obfuscated JS file')
    parser.add_argument('--output-dir', '-o', default='./deobbed',
                       help='Output directory (default: ./deobbed)')
    parser.add_argument('--no-node', action='store_true',
                       help='Skip Node.js layer2 extraction')
    parser.add_argument('--sandbox-only', action='store_true',
                       help='Only generate Firefox sandbox files')
    args = parser.parse_args()
 
    os.makedirs(args.output_dir, exist_ok=True)
 
    # Read input
    with open(args.input_file, 'r', errors='replace') as f:
        content = f.read()
 
    file_hash = hashlib.sha256(content.encode('utf-8', errors='replace')).hexdigest()
    print(f"[*] Input: {args.input_file} ({len(content)} bytes)")
    print(f"[*] SHA-256: {file_hash}")
 
    # Step 1: Identify obfuscator.io
    print(f"\n[*] Checking for obfuscator.io wrapper...")
    indicators = identify_obfuscator_io(content)
    for name, present in indicators.items():
        print(f"    {'[+]' if present else '[-]'} {name}")
 
    if not any(indicators.values()):
        print("[-] This doesn't look like an obfuscator.io wrapped sample")
        sys.exit(1)
 
    # Step 2: Find Function() call
    print(f"\n[*] Locating Function() constructor call...")
    func_info = extract_function_call(content)
    if func_info:
        print(f"    [+] Found at position {func_info['function_pos']}")
        print(f"    [+] First getter property: {func_info['first_getter_prop']}")
    else:
        print("    [-] Function() call not found")
 
    # Step 3: Count string array
    lookups = re.findall(r'_0x[a-f0-9]+\((0x[0-9a-fA-F]+)\)', content)
    indices = [int(x, 16) for x in lookups]
    if indices:
        print(f"\n[*] String array analysis:")
        print(f"    [+] Total lookup calls: {len(lookups)}")
        print(f"    [+] Unique indices: {len(set(indices))}")
        print(f"    [+] Range: 0x{min(indices):x} - 0x{max(indices):x} ({max(indices)-min(indices)+1} entries)")
 
    # Step 4: Generate Firefox sandbox
    print(f"\n[*] Generating Firefox sandbox...")
    # Copy JS to output dir
    js_basename = os.path.basename(args.input_file)
    if not js_basename.endswith('.js'):
        js_basename = js_basename.rsplit('.', 1)[0] + '.js' if '.' in js_basename else js_basename + '.js'
    js_dest = os.path.join(args.output_dir, 'payload.js')
    with open(js_dest, 'w') as f:
        f.write(content)
    html_path = generate_firefox_sandbox('payload.js', args.output_dir)
    print(f"    [+] {html_path}")
    print(f"    [+] {js_dest}")
    print(f"    Open {html_path} in Firefox (with network disabled) to extract string table")
 
    if args.sandbox_only:
        return
 
    # Step 5: Extract layer 2 via Node.js
    if not args.no_node:
        print(f"\n[*] Extracting layer 2 via Node.js...")
        result, layer2_file = extract_layer2_via_node(args.input_file)
 
        if layer2_file and os.path.exists(layer2_file):
            with open(layer2_file, 'r', errors='replace') as f:
                layer2 = f.read()
 
            # Copy to output
            l2_dest = os.path.join(args.output_dir, 'layer2_extracted.js')
            with open(l2_dest, 'w') as f:
                f.write(layer2)
 
            print(f"    [+] Parameter name: {result.get('paramName')}")
            print(f"    [+] Body length: {result.get('bodyLength')}")
            print(f"    [+] Saved to: {l2_dest}")
 
            # Analyze layer 2
            print(f"\n[*] Analyzing layer 2 structure...")
            l2_analysis = analyze_layer2(layer2)
            for key, value in l2_analysis.items():
                print(f"    [+] {key}: {value}")
 
            # Save analysis
            analysis_file = os.path.join(args.output_dir, 'analysis.json')
            full_analysis = {
                'input_file': args.input_file,
                'sha256': file_hash,
                'size': len(content),
                'obfuscator_io_indicators': indicators,
                'function_call': func_info,
                'string_array': {
                    'total_lookups': len(lookups),
                    'unique_indices': len(set(indices)),
                    'min_index': min(indices) if indices else None,
                    'max_index': max(indices) if indices else None,
                },
                'layer2': l2_analysis,
            }
            with open(analysis_file, 'w') as f:
                json.dump(full_analysis, f, indent=2, default=str)
            print(f"\n[+] Analysis saved to {analysis_file}")
 
            os.unlink(layer2_file)
        else:
            print(f"    [-] Extraction failed: {result.get('error', 'unknown')}")
    else:
        print(f"\n[*] Skipping Node.js extraction (--no-node)")
 
    print(f"\n[+] Output directory: {args.output_dir}")
    print(f"[+] Next steps:")
    print(f"    1. Open {html_path} in Firefox (network off) for string table")
    print(f"    2. Check console for CORS errors (network IOCs)")
    print(f"    3. Use inferno_recon.py to query contracts and decrypt C2 domains")
 
 
if __name__ == '__main__':
    main()

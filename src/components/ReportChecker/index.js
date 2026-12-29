import React, {useState} from 'react';
import {parseReport, verifySignature, parseModKey, decrypt, analyze, listCode} from '@site/src/rapsheet/core';
import {SIGNING_KEYS, REFERENCE} from '@site/src/rapsheet/config';
import styles from './styles.module.css';

const REF = {
  hashes: REFERENCE.items.map((i) => i.hash),
  fingerprint: listCode(REFERENCE.items.map((i) => i.hash)),
  date: REFERENCE.date,
};

function lineClass(line) {
  if (/  !!  |^Result:\s+RED|ATTACHED to the game|^ID:.*\*$/.test(line)) return styles.lineNope;
  if (/  \?\?  |^NOT LISTED|NOT in the reference list|^Result:\s+ORANGE|CLOSED DURING THE GAME|STARTED AFTER THE GAME/.test(line)) return styles.lineWarn;
  return undefined;
}

function highlight(text) {
  return text.split('\n').map((line, i) => (
    <span key={i} className={lineClass(line)}>{line + '\n'}</span>
  ));
}

export default function ReportChecker() {
  const [report, setReport] = useState(null);
  const [signature, setSignature] = useState(null);
  const [error, setError] = useState('');
  const [modError, setModError] = useState('');
  const [over, setOver] = useState(false);
  const [modKey, setModKey] = useState('');
  const [result, setResult] = useState(null);

  async function readFile(file) {
    if (!file) return;
    setResult(null);
    setModError('');

    const bytes = new Uint8Array(await file.arrayBuffer());

    const rep = parseReport(bytes);
    if (!rep.ok) {
      setError(rep.error);
      setReport(null);
      setSignature(null);
      return;
    }

    setError('');
    setReport(rep);
    setSignature(verifySignature(rep, SIGNING_KEYS));
  }

  function handleDecrypt() {
    try {
      const m = /^(?:RSMK-PRIV:)?([A-Za-z0-9+/]{43}=)$/.exec(modKey.trim());
      const {sk} = parseModKey('RSMK-PRIV:' + m[1]);
      const full = decrypt(report.data, sk);
      const analysis = analyze(report, signature, full, REF);
      setModError('');
      setResult({full: full, checks: analysis.checks});
    } catch (e) {
      setResult(null);
      setModError('Wrong moderator key.');
    }
  }

  async function readKeyFile(file) {
    if (!file) return;
    const text = await file.text();
    const m = /RSMK-PRIV:\s*([A-Za-z0-9+/]{43}=)/.exec(text) || /^\s*([A-Za-z0-9+/]{43}=)\s*$/.exec(text);
    if (!m) {
      setModError('No key found in this file.');
      return;
    }
    setModError('');
    setModKey(m[1]);
  }

  return (
    <div>
      <label
        className={over ? styles.drop + ' ' + styles.over : styles.drop}
        onDragOver={(e) => { e.preventDefault(); setOver(true); }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          readFile(e.dataTransfer.files[0]);
        }}>
        <input
          type="file"
          accept=".log"
          onChange={(e) => {
            readFile(e.target.files[0]);
            e.target.value = '';
          }}
        />
        <b className={styles.title}>Drop a RapSheet report here</b>
        <span className={styles.hint}>or click to choose a <i>rapsheet-DD-MM-YYYY-hh-mm-ss.log</i> file.</span>
      </label>

      {error && <p className={styles.nope + ' ' + styles.message}>{error}</p>}
      {report && (
        <>
          <p className={signature.ok ? styles.ok + ' ' + styles.message : styles.nope}>
            {signature.ok
              ? 'Signature valid: written by RapSheet, not modified since.'
              : signature.reason}
          </p>
          <pre>{highlight(report.part1)}</pre>

          <h2 className={styles.modTitle}>Moderators</h2>
          <textarea className={styles.key} value={modKey} onChange={(e) => setModKey(e.target.value)} onDragOver={(e) => { if (e.dataTransfer.types.includes('Files')) e.preventDefault(); }} onDrop={(e) => { if (!e.dataTransfer.files.length) return; e.preventDefault(); readKeyFile(e.dataTransfer.files[0]); }} placeholder="Paste or drop the key file here..."/>
          <label className={styles.keyFile}>
            or choose the key file
            <input type="file" accept=".key" onChange={(e) => { readKeyFile(e.target.files[0]); e.target.value = ''; }} />
          </label>
          <button className={`button button--primary ${styles.decrypt}`} onClick={handleDecrypt}>Decrypt</button>
          {modError && <p className={styles.nope + ' ' + styles.message}>{modError}</p>}
        </>
      )}
      {result && (
        <>
          <ul className={styles.message}>{result.checks.map((c, i) => <li key={i} className={styles[c.level]}>{c.msg}</li>)}</ul>
          <pre>{highlight(result.full)}</pre>
        </>
      )}
    </div>
  );
}
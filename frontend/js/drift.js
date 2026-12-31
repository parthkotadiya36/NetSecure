// Browser-only view. The public demo supplies fixtures and never calls the API.
function mountDrift(reports, load, demo = false) {
    const panel = document.getElementById('drift-panel');
    const choice = document.getElementById('drift-report');
    const status = document.getElementById('drift-status');
    const message = document.getElementById('drift-message');
    const bars = document.getElementById('drift-bars');
    const details = document.getElementById('drift-explain');
    const save = document.getElementById('drift-save');
    const link = document.getElementById('drift-link');
    let request = 0;

    const completed = reports.filter(report => report.status === 'COMPLETED');
    panel.hidden = false;
    if (!completed.length) {
        choice.hidden = true;
        status.textContent = 'Waiting for a completed report';
        message.textContent = 'When reports are available, compare changes against earlier results for the same target and profile.';
        return;
    }

    function item(tag, text, className) {
        const el = document.createElement(tag);
        el.textContent = text;
        if (className) el.className = className;
        return el;
    }

    for (const report of completed) {
        const label = [report.target, report.scan_profile.replaceAll('_', ' '),
            formatDate(report.completed_at || report.started_at)].join(' · ');
        choice.add(new Option(label, report.id));
    }

    function draw(metric, denominator) {
        const row = item('div', '', 'measure');
        const { current, median, delta, name } = metric;
        const track = item('div', '', 'measure-track');
        track.setAttribute('aria-hidden', 'true');
        const fill = item('span', '', 'measure-fill');
        fill.style.width = (100 * current / denominator) + '%';
        track.append(fill);
        if (median !== null) {
            const tick = item('span', '', 'measure-tick');
            tick.style.left = (100 * median / denominator) + '%';
            track.append(tick);
        }
        const note = delta === null ? 'No median' : 'Median ' + median + ' · ' +
            (delta === 0 ? 'unchanged' : (delta > 0 ? '+' : '') + delta);
        row.append(item('span', name), item('strong', current), track, item('small', note));
        bars.append(row);
    }

    async function update() {
        const token = ++request;
        const id = choice.value;
        bars.replaceChildren();
        status.textContent = 'Comparing saved reports…';
        panel.dataset.state = 'loading';
        message.textContent = '';
        details.hidden = save.hidden = link.hidden = true;
        try {
            const result = await load(id);
            if (token !== request) return;
            const { baseline_size, minimum_history, metrics, tail_fraction } = result;
            const explanations = {
                unusual: ['Unusual change', 'Compare the changes with planned work before investigating.'],
                typical: ['Within the usual range', 'Review individual findings separately. Similar counts can hide different issues.'],
                insufficient_history: ['Building a baseline', 'The model needs ' + minimum_history + ' earlier reports to score a change.']
            };
            const [title, note] = explanations[result.status];
            const scale = Math.max(1, ...metrics.flatMap(m => [m.current, m.median ?? 0]));
            metrics.forEach(metric => draw(metric, scale));
            panel.dataset.state = result.status;
            status.textContent = title;
            message.textContent = baseline_size + ' earlier ' + (baseline_size === 1 ? 'report' : 'reports') +
                ' for the same target and profile. ' + note;
            document.getElementById('drift-rank').textContent = tail_fraction === null ? '' :
                'Tail fraction ' + (100 * tail_fraction).toFixed(1) + '%. ';
            link.href = 'results.html?id=' + encodeURIComponent(id);
            details.hidden = save.hidden = link.hidden = false;
            save.onclick = () => {
                const data = { source: demo ? 'synthetic example' : 'saved report', status: result.status,
                    baseline_size, minimum_history, tail_fraction,
                    metrics: metrics.map(({name, current, median, delta}) => ({name, current, median, delta})) };
                const a = document.createElement('a');
                a.download = 'netsecure-comparison.json';
                a.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'}));
                a.click();
                setTimeout(() => URL.revokeObjectURL(a.href), 1000);
            };
        } catch {
            if (token !== request) return;
            bars.replaceChildren();
            status.textContent = 'Comparison unavailable';
            message.textContent = 'Check the backend version and refresh. Saved reports are still available below.';
        }
    }
    choice.addEventListener('change', update);
    update();
}

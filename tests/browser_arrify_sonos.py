"""Headless regression for native Sonos labels and parallel playback cards."""
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=['--no-sandbox'])
        try:
            page = browser.new_page()
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))
            page.set_content('''<section><div id="overview-listening-list"></div></section>
                <span id="ops-listeners"></span><span id="ops-arrify-state"></span>
                <div id="arrifyPlayback"></div>''')
            page.evaluate('''() => {
              window.renderPlaybackTable = (node, rows) => node.textContent = JSON.stringify(rows);
              const make = (id, source, client, device, playing) => ({
                session_id:id, source, client_type:client, device, output:source==='sonos'||source==='alexa'?'Sonos':'Headphones',
                state:playing?'playing':'paused', playing, media_type:'music', title:'Example track', creator:'Artist', album:'Album',
                display_name:'Listener', fresh_seconds:20, position_seconds:42, duration_seconds:210,
                encoding:'MP3', client_ip:source==='sonos'?'192.168.1.20':null, bandwidth_bps:null
              });
              window.fetch = async () => ({ok:true, json:async () => ({status:'available',
                sessions:[make('sonos-group','sonos','sonos','Bedroom + 1',true),
                          make('alexa-room','alexa','alexa','Kitchen',false),
                          make('phone','library','ios','iPhone',true)], alexa_activity:[]})});
            }''')
            page.add_script_tag(path=str(ROOT / 'edgewatch/static/arrify.js'))
            page.locator('[data-session-id="sonos-group"]').wait_for()
            sonos = page.locator('[data-session-id="sonos-group"]')
            assert sonos.locator('.mode-pill').inner_text() == 'Sonos · music'
            assert sonos.locator('dt').first.inner_text() == 'Speaker'
            assert sonos.locator('.arrify-playback-device').inner_text() == 'Bedroom + 1'
            assert 'Sonos · Bedroom + 1' in sonos.inner_text()
            assert 'Unknown client' not in sonos.inner_text()
            assert sonos.locator('small[title]').get_attribute('title') == 'Observed Sonos group coordinator IP address'
            assert sonos.locator('.plex-art-bandwidth strong').inner_text() == 'Unavailable'
            assert page.locator('[data-session-id="alexa-room"] .mode-pill').inner_text() == 'Alexa · music'
            assert 'iOS App' in page.locator('[data-session-id="phone"]').inner_text()
            assert page.locator('#ops-listeners').inner_text() == '2'
            assert page.locator('.stream-grid > article').count() == 3
            assert errors == [], errors
            print('PASS: Sonos group/source/IP labels; parallel Alexa/iOS cards; paused exclusion; unknown bandwidth preserved.')
        finally:
            browser.close()


if __name__ == '__main__':
    main()

"""Browser regression with local fixtures; never submits settings to a live server."""
import json
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=['--no-sandbox'])
        try:
            for width in (390, 1440):
                page = browser.new_page(viewport={'width': width, 'height': 1000})
                errors, writes = [], []
                page.on('pageerror', lambda error, sink=errors: sink.append(str(error)))
                page.set_content('<div id="edgewatchManagementContent"><section class="edgewatch-notification-panel"></section></div>')
                page.add_style_tag(path=str(ROOT / 'edgewatch/static/callcentric-voice.css'))
                page.evaluate('''() => {
                    window.voiceWrites = [];
                    window.voiceStatus = {settings:{enabled:false,username:'',destination:'',delay_seconds:120,
                        retry_seconds:300,max_attempts:3,daily_limit:10,minimum_severity:'critical'},
                        password_configured:false,configured:false,dependencies:{sip_client:true,speech:true,sip_modules:true},
                        history:[],snapshot_fresh:true,registration_ready:false,registration:{result:'not_checked'},
                        voice:{name:'Professional US English · local neural voice',professional:true,preview_available:false}};
                    window.fetch = async (url, options) => {
                        if (!url.startsWith('/api/v1/admin/voice')) throw Error('Unexpected endpoint');
                        if (options.method === 'POST') {
                            const body = JSON.parse(options.body);
                            window.voiceWrites.push({url,action:options.headers['X-EdgeWatch-Action'],body});
                            if (url.endsWith('/test')) return {ok:true,json:async()=>({detail:'A test call will be placed to the saved destination'})};
                            if (url.endsWith('/register')) return {ok:true,json:async()=>({detail:'Checking registration. No phone call will be placed.'})};
                            window.voiceStatus.settings = {...body};
                            delete window.voiceStatus.settings.password;
                            window.voiceStatus.password_configured = Boolean(body.password);
                            window.voiceStatus.configured = true;
                            window.voiceStatus.registration_ready = true;
                        }
                        return {ok:true,json:async()=>window.voiceStatus};
                    };
                }''')
                page.add_script_tag(path=str(ROOT / 'edgewatch/static/callcentric-voice.js'))
                page.locator('#voice-username').wait_for()
                assert page.get_by_role('button', name='Call my saved number').is_disabled()
                assert not page.locator('#voice-enabled').is_checked()
                assert page.get_by_role('button', name='Check registration').is_disabled()
                page.locator('#voice-username').fill('17770000000101')
                page.locator('#voice-password').fill('fixture-only')
                page.locator('#voice-destination').fill('+12025550123')
                page.get_by_role('button', name='Save voice settings').click()
                page.wait_for_function("window.voiceWrites.length === 1")
                assert page.locator('#voice-password').input_value() == ''
                assert not page.locator('#voice-enabled').is_checked()
                page.get_by_role('button', name='Check registration').click()
                page.wait_for_function("window.voiceWrites.length === 2")
                page.get_by_role('button', name='Call my saved number').click()
                page.wait_for_function("window.voiceWrites.length === 3")
                writes = page.evaluate('window.voiceWrites')
                assert writes[0]['action'] == 'admin-voice-settings'
                assert writes[0]['body']['enabled'] is False
                assert writes[1]['action'] == 'admin-voice-register'
                assert writes[1]['body'] == {}
                assert writes[2]['action'] == 'admin-voice-test'
                assert writes[2]['body'] == {}
                assert page.locator('.callcentric-voice-panel').count() == 1
                assert page.locator('.voice-form').evaluate('(node)=>getComputedStyle(node).gridTemplateColumns.split(" ").length') == (1 if width == 390 else 2)
                assert not errors, errors
                page.close()
            print(json.dumps({'mobile_desktop': 'passed', 'disabled_default': True, 'password_cleared_after_save': True,
                              'scoped_settings_and_test_actions': True, 'no_duplicate_panels': True, 'browser_errors': []}))
        finally:
            browser.close()


if __name__ == '__main__':
    main()

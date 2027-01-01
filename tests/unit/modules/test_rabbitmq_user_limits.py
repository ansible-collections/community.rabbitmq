# -*- coding: utf-8 -*-

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

import json

import pytest

from ansible_collections.community.rabbitmq.plugins.modules import rabbitmq_user_limits
from ansible_collections.community.rabbitmq.tests.unit.compat.mock import patch
from ansible_collections.community.rabbitmq.tests.unit.modules.utils import AnsibleExitJson, exit_json, fail_json, set_module_args
from ansible.module_utils import basic


@pytest.mark.parametrize('current_limits, state, changed', [
    ({'max-connections': 64, 'max-channels': 256}, 'present', False),
    ({'max-connections': 32, 'max-channels': 256}, 'present', True),
    ({}, 'present', True),
    ({'max-connections': 64, 'max-channels': 256}, 'absent', True),
    ({}, 'absent', False),
])
def test_user_limits_check_mode(current_limits, state, changed):
    args = dict(
        user='synthetic-user',
        max_connections=64,
        max_channels=256,
        state=state,
        _ansible_check_mode=True,
    )
    with patch.multiple(basic.AnsibleModule, exit_json=exit_json, fail_json=fail_json):
        with set_module_args(args):
            with patch.object(basic.AnsibleModule, 'get_bin_path', return_value='/rabbitmqctl'):
                with patch.object(basic.AnsibleModule, 'run_command') as run_command:
                    run_command.side_effect = [
                        (0, 'RabbitMQ version: 3.8.10\n', ''),
                        (0, json.dumps(current_limits), ''),
                    ]
                    with pytest.raises(AnsibleExitJson) as exc:
                        rabbitmq_user_limits.main()

                    assert exc.value.args[0]['changed'] == changed
                    assert [call[0][0] for call in run_command.call_args_list] == [
                        ['/rabbitmqctl', '-q', 'status'],
                        ['/rabbitmqctl', '-q', 'list_user_limits', '--user', 'synthetic-user'],
                    ]

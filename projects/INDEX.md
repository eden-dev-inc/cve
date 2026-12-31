# Local project index · 1.22.0

Use the linked project or source with the [protocol SDK](README.md#which-sdk-do-these-modules-use).
Each advisory has one current source. The SDK archive and manifest digests must both match.
The Cases column shows the total number of examples. The Refusals column shows how many should be rejected.
Of 1840 CLI projects, 171 check continued traffic only. They need separate tests of the proposed protection. Edit counts describe proposals in the emulator.
Projects without EDIT can continue or refuse requests. Only a reviewed correction can offer [Sanitize](README.md#choose-block-or-sanitize).
CLI check uses [measured CLI results](../proof/cli-current.json) for 2.44.0. Run the [branch check](README.md#check-the-branch) again after changing tools or source.
The [target image](../proof/release-target.json) is Full 0.13.1 for Linux AMD64. See the release target for the installer used in the retained listener checks. Pending means the project has no verified listener result on that image. An unavailable project needs a separate workflow.
The [earlier image](../proof/sphinx-released-0.13.0.json) ran [these projects](../proof/cli-encoding-2.41.1.json) on an isolated HTTP/1 listener.
See [per-project results](../proof/sphinx-released-0.13.0.csv) and [how to repeat the checks](PREVIEW.md#released-sphinx-image).
[Earlier CLI results](../proof/local-encoding-2.41.1.csv) and [Service fixture results](../proof/service-encoding-2.41.1.csv) cover only the projects measured in those runs.
The [Service fixture](PREVIEW.md#service-fixture) used an isolated test build. The [Sphinx preview](PREVIEW.md#private-listener-run) column covers only the earlier image.
Check [release intake](../docs/patch-readiness.md#release-intake) before use. Each hold applies independently.

| Advisory | Local project or reason | Cases | Refusals | CLI check | Target 0.13.1 | Earlier 0.13.0 | Service fixture | Sphinx preview | Ledger |
| --- | --- | ---: | ---: | --- | --- | --- | --- | --- | --- |
| [CVE-2008-10003](../cve/CVE-2008-10003/README.md) | [flashgames-game-page](flashgames-game-page/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2012-10064](../cve/CVE-2012-10064/README.md) | [omni-secure-example-upload](omni-secure-example-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2012-20003](../cve/CVE-2012-20003/README.md) | [custom-tables-frame-pause](custom-tables-frame-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2012-20004](../cve/CVE-2012-20004/README.md) | [knews-fontpicker-pause](knews-fontpicker-pause/) | 19 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2014-125132](../cve/CVE-2014-125132/README.md) | [blogroll-fun-script-pause](blogroll-fun-script-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2014-8361](../cve/CVE-2014-8361/README.md) | [realtek-miniigd-newinternalclient-guard](realtek-miniigd-newinternalclient-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2015-10081](../cve/CVE-2015-10081/README.md) | [submit-by-mail-edit-list](submit-by-mail-edit-list/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2015-10145](../cve/CVE-2015-10145/README.md) | [gargoyle-command-script](gargoyle-command-script/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2015-20117](../cve/CVE-2015-20117/README.md) | [realtyscript-administrator-management](realtyscript-administrator-management/) | 25 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2015-20121](../cve/CVE-2015-20121/README.md) | [realtyscript-users-mailer](realtyscript-users-mailer/) | 19 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2015-20130](../cve/CVE-2015-20130/README.md) | [netsweeper-server-log-view-pause](netsweeper-server-log-view-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2015-5468](../cve/CVE-2015-5468/README.md) | [wp-e-commerce-shop-styling-download-path-guard](wp-e-commerce-shop-styling-download-path-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2016-10972](../cve/CVE-2016-10972/README.md) | [wordpress-newspaper-theme-options-guard](wordpress-newspaper-theme-options-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2017-5689](../cve/CVE-2017-5689/README.md) | [intel-amt-digest-authentication-guard](intel-amt-digest-authentication-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2017-7921](../cve/CVE-2017-7921/README.md) | [hikvision-securityserver-access-guard](hikvision-securityserver-access-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2018-25152](../cve/CVE-2018-25152/README.md) | [ecessa-ev150-user-management](ecessa-ev150-user-management/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25186](../cve/CVE-2018-25186/README.md) | [tina4-profile-updates](tina4-profile-updates/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25248](../cve/CVE-2018-25248/README.md) | [mybb-downloads-page](mybb-downloads-page/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25349](../cve/CVE-2018-25349/README.md) | [userspice-forwarded-for](userspice-forwarded-for/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25393](../cve/CVE-2018-25393/README.md) | [navigate-download](navigate-download/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25409](../cve/CVE-2018-25409/README.md) | [simpkh-manager-action](simpkh-manager-action/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25410](../cve/CVE-2018-25410/README.md) | [simpkh-media-reads](simpkh-media-reads/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25412](../cve/CVE-2018-25412/README.md) | [deltasql-document-upload](deltasql-document-upload/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25413](../cve/CVE-2018-25413/README.md) | [aiopmsd-search-reads](aiopmsd-search-reads/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25414](../cve/CVE-2018-25414/README.md) | [aiopmsd-actor-reads](aiopmsd-actor-reads/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25415](../cve/CVE-2018-25415/README.md) | [aiopmsd-director-reads](aiopmsd-director-reads/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25416](../cve/CVE-2018-25416/README.md) | [aiopmsd-country-reads](aiopmsd-country-reads/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25417](../cve/CVE-2018-25417/README.md) | [aiopmsd-quality-reads](aiopmsd-quality-reads/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25418](../cve/CVE-2018-25418/README.md) | [aiopmsd-year-reads](aiopmsd-year-reads/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25419](../cve/CVE-2018-25419/README.md) | [aiopmsd-genre-reads](aiopmsd-genre-reads/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2018-25420](../cve/CVE-2018-25420/README.md) | [aiopmsd-watch-reads](aiopmsd-watch-reads/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25139](../cve/CVE-2019-25139/README.md) | [coming-soon-data-reset](coming-soon-data-reset/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25156](../cve/CVE-2019-25156/README.md) | [agency-search](agency-search/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25258](../cve/CVE-2019-25258/README.md) | [logicaldoc-thumbnail-conversion](logicaldoc-thumbnail-conversion/) | 25 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25277](../cve/CVE-2019-25277/README.md) | [facesentry-plugin-install](facesentry-plugin-install/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25280](../cve/CVE-2019-25280/README.md) | [yahei-speed-check](yahei-speed-check/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25337](../cve/CVE-2019-25337/README.md) | [owncloud-legacy-share-reads](owncloud-legacy-share-reads/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25404](../cve/CVE-2019-25404/README.md) | [comodo-dome-admins-post](comodo-dome-admins-post/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25412](../cve/CVE-2019-25412/README.md) | [comodo-dome-time-post](comodo-dome-time-post/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25413](../cve/CVE-2019-25413/README.md) | [comodo-dome-ips-rules](comodo-dome-ips-rules/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25414](../cve/CVE-2019-25414/README.md) | [comodo-dome-ips-appid](comodo-dome-ips-appid/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25418](../cve/CVE-2019-25418/README.md) | [comodo-dome-group-post](comodo-dome-group-post/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25423](../cve/CVE-2019-25423/README.md) | [comodo-dome-proxy-post](comodo-dome-proxy-post/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25506](../cve/CVE-2019-25506/README.md) | [freesms-login-action](freesms-login-action/) | 19 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25577](../cve/CVE-2019-25577/README.md) | [seotoaster-theme-edit-posts](seotoaster-theme-edit-posts/) | 17 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25671](../cve/CVE-2019-25671/README.md) | [va-max-change-ip](va-max-change-ip/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25676](../cve/CVE-2019-25676/README.md) | [ask-expert-search-details](ask-expert-search-details/) | 17 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25684](../cve/CVE-2019-25684/README.md) | [opendocman-search-read](opendocman-search-read/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25699](../cve/CVE-2019-25699/README.md) | [newsbull-record-pages](newsbull-record-pages/) | 31 | 16 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25703](../cve/CVE-2019-25703/README.md) | [impresscms-admin-submissions](impresscms-admin-submissions/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-25713](../cve/CVE-2019-25713/README.md) | [myt-charge-admin-post](myt-charge-admin-post/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2019-7256](../cve/CVE-2019-7256/README.md) | [linear-emerge-e3-command-injection-guard](linear-emerge-e3-command-injection-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2020-11978](../cve/CVE-2020-11978/README.md) | [airflow-example-dag-trigger-guard](airflow-example-dag-trigger-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 16 | 10 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2020-11981](../cve/CVE-2020-11981/README.md) | [airflow-celery-queue-guard](airflow-celery-queue-guard/) | 3 | 1 | passed | pending | both decisions | passed | listener | blocked |
| [CVE-2020-13927](../cve/CVE-2020-13927/README.md) | [airflow-experimental-api-guard](airflow-experimental-api-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2020-36706](../cve/CVE-2020-36706/README.md) | [simplepress-forum-file-upload](simplepress-forum-file-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2020-36847](../cve/CVE-2020-36847/README.md) | [simple-file-list-executable-rename-guard](simple-file-list-executable-rename-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2020-36848](../cve/CVE-2020-36848/README.md) | [total-upkeep-backup-metadata](total-upkeep-backup-metadata/) | 17 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2020-36849](../cve/CVE-2020-36849/README.md) | [ait-csv-upload-handler](ait-csv-upload-handler/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2020-36896](../cve/CVE-2020-36896/README.md) | [qihang-signage-user-document-access](qihang-signage-user-document-access/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2020-36909](../cve/CVE-2020-36909/README.md) | [snapgear-sg560-config-post](snapgear-sg560-config-post/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2020-36966](../cve/CVE-2020-36966/README.md) | [dolibarr-ldap-settings](dolibarr-ldap-settings/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2020-36968](../cve/CVE-2020-36968/README.md) | [mmonit-user-lookups](mmonit-user-lookups/) | 20 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2020-36969](../cve/CVE-2020-36969/README.md) | [mmonit-user-updates](mmonit-user-updates/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2020-37002](../cve/CVE-2020-37002/README.md) | [ajenti-terminal-creation](ajenti-terminal-creation/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2020-37104](../cve/CVE-2020-37104/README.md) | [astpp-database-backup](astpp-database-backup/) | 15 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2020-37214](../cve/CVE-2020-37214/README.md) | [voyager-administrative-assets](voyager-administrative-assets/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2021-22204](../cve/CVE-2021-22204/README.md) | [exiftool-djvu-input-guard](exiftool-djvu-input-guard/) | 4 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2021-38540](../cve/CVE-2021-38540/README.md) | [airflow-variable-import-guard](airflow-variable-import-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2021-43798](../cve/CVE-2021-43798/README.md) | [grafana-plugin-path-traversal-file-read-guard](grafana-plugin-path-traversal-file-read-guard/) | 4 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2021-44228](../cve/CVE-2021-44228/README.md) | [log4j-jndi-lookup-guard](log4j-jndi-lookup-guard/) · Block or Sanitize · 3 edits | 5 | 0 | passed | block_and_sanitize | unmeasured | unmeasured | compile only | pending |
| [CVE-2021-4431](../cve/CVE-2021-4431/README.md) | [fmdataapi-sample](fmdataapi-sample/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2021-47747](../cve/CVE-2021-47747/README.md) | [metern-admin-settings](metern-admin-settings/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2021-47851](../cve/CVE-2021-47851/README.md) | [mini-mouse-command](mini-mouse-command/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2021-47872](../cve/CVE-2021-47872/README.md) | [seo-panel-archive](seo-panel-archive/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2021-47897](../cve/CVE-2021-47897/README.md) | [peel-change-params](peel-change-params/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2021-47938](../cve/CVE-2021-47938/README.md) | [impresscms-autotask-modifications](impresscms-autotask-modifications/) | 14 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2021-47942](../cve/CVE-2021-47942/README.md) | [hacs-file-delivery](hacs-file-delivery/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2021-47954](../cve/CVE-2021-47954/README.md) | [layerbb-search-submissions](layerbb-search-submissions/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2022-24288](../cve/CVE-2022-24288/README.md) | [airflow-example-dag-param-guard](airflow-example-dag-param-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 16 | 10 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2022-25486](../cve/CVE-2022-25486/README.md) | [cuppacms-url-parameter-guard](cuppacms-url-parameter-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2022-40127](../cve/CVE-2022-40127/README.md) | [airflow-run-id-trigger-guard](airflow-run-id-trigger-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 16 | 10 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2022-4933](../cve/CVE-2022-4933/README.md) | [dolibarr-supplier-price-interface](dolibarr-supplier-price-interface/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2022-4957](../cve/CVE-2022-4957/README.md) | [librespeed-result-statistics](librespeed-result-statistics/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2022-4985](../cve/CVE-2022-4985/README.md) | [h500s-activation-read](h500s-activation-read/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2022-50896](../cve/CVE-2022-50896/README.md) | [testa-login-redirect](testa-login-redirect/) | 20 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2022-50939](../cve/CVE-2022-50939/README.md) | [e107-admin-image](e107-admin-image/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0706](../cve/CVE-2023-0706/README.md) | [medical-certificate-manage-record](medical-certificate-manage-record/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0781](../cve/CVE-2023-0781/README.md) | [canteen-remove-order](canteen-remove-order/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0785](../cve/CVE-2023-0785/README.md) | [best-news-availability](best-news-availability/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0903](../cve/CVE-2023-0903/README.md) | [employee-task-edits](employee-task-edits/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0904](../cve/CVE-2023-0904/README.md) | [employee-task-details](employee-task-details/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0912](../cve/CVE-2023-0912/README.md) | [auto-dealer-view-transaction](auto-dealer-view-transaction/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0913](../cve/CVE-2023-0913/README.md) | [auto-dealer-sell-vehicle](auto-dealer-sell-vehicle/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0915](../cve/CVE-2023-0915/README.md) | [auto-dealer-user-management](auto-dealer-user-management/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0945](../cve/CVE-2023-0945/README.md) | [best-pos-add-category](best-pos-add-category/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0964](../cve/CVE-2023-0964/README.md) | [sales-tracker-view-product](sales-tracker-view-product/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0987](../cve/CVE-2023-0987/README.md) | [online-pizza-checkout](online-pizza-checkout/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-0997](../cve/CVE-2023-0997/README.md) | [moosikay-order-posts](moosikay-order-posts/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1035](../cve/CVE-2023-1035/README.md) | [clinics-patient-update-user](clinics-patient-update-user/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1038](../cve/CVE-2023-1038/README.md) | [reviewer-pretest-question-views](reviewer-pretest-question-views/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1041](../cve/CVE-2023-1041/README.md) | [responsive-tourism-ratings](responsive-tourism-ratings/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1042](../cve/CVE-2023-1042/README.md) | [pet-shop-order-updates](pet-shop-order-updates/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1053](../cve/CVE-2023-1053/README.md) | [music-gallery-category-views](music-gallery-category-views/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1054](../cve/CVE-2023-1054/README.md) | [music-gallery-user-management](music-gallery-user-management/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1056](../cve/CVE-2023-1056/README.md) | [doctor-scheduling-doctor-patient](doctor-scheduling-doctor-patient/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1061](../cve/CVE-2023-1061/README.md) | [doctor-scheduling-doctor-edits](doctor-scheduling-doctor-edits/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1099](../cve/CVE-2023-1099/README.md) | [student-management-class-edit](student-management-class-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1131](../cve/CVE-2023-1131/README.md) | [computer-parts-customer](computer-parts-customer/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1165](../cve/CVE-2023-1165/README.md) | [crmeb-java-system-order-list](crmeb-java-system-order-list/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1180](../cve/CVE-2023-1180/README.md) | [sourcecodester-hematology-print](sourcecodester-hematology-print/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1254](../cve/CVE-2023-1254/README.md) | [sourcecodester-birthing-print](sourcecodester-birthing-print/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1290](../cve/CVE-2023-1290/README.md) | [sales-tracker-view-client](sales-tracker-view-client/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1291](../cve/CVE-2023-1291/README.md) | [sales-tracker-manage-client](sales-tracker-manage-client/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1302](../cve/CVE-2023-1302/README.md) | [file-tracker-borrow](file-tracker-borrow/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1309](../cve/CVE-2023-1309/README.md) | [graduate-tracer-it-search](graduate-tracer-it-search/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1328](../cve/CVE-2023-1328/README.md) | [guizhou-cms-content](guizhou-cms-content/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1351](../cve/CVE-2023-1351/README.md) | [computer-parts-customer-transactions](computer-parts-customer-transactions/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1366](../cve/CVE-2023-1366/README.md) | [yoga-registration-categories](yoga-registration-categories/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1394](../cve/CVE-2023-1394/README.md) | [graduate-tracer-bsite](graduate-tracer-bsite/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1395](../cve/CVE-2023-1395/README.md) | [yoga-registration-user-list](yoga-registration-user-list/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1397](../cve/CVE-2023-1397/README.md) | [student-management-profile](student-management-profile/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1398](../cve/CVE-2023-1398/README.md) | [teacms-upload](teacms-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1407](../cve/CVE-2023-1407/README.md) | [study-center-manage-user](study-center-manage-user/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1432](../cve/CVE-2023-1432/README.md) | [food-order-admin-settings](food-order-admin-settings/) | 13 | 2 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1459](../cve/CVE-2023-1459/README.md) | [canteen-username-changes](canteen-username-changes/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1461](../cve/CVE-2023-1461/README.md) | [canteen-category-add](canteen-category-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1464](../cve/CVE-2023-1464/README.md) | [medicine-tracker-root-user-save](medicine-tracker-root-user-save/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1475](../cve/CVE-2023-1475/README.md) | [canteen-user-creation](canteen-user-creation/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1479](../cve/CVE-2023-1479/README.md) | [simple-music-player-save](simple-music-player-save/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1483](../cve/CVE-2023-1483/README.md) | [teacms-all-articles](teacms-all-articles/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1484](../cve/CVE-2023-1484/README.md) | [xzjie-cms-uploads](xzjie-cms-uploads/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1497](../cve/CVE-2023-1497/README.md) | [shopping-cart-uploaderm](shopping-cart-uploaderm/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1502](../cve/CVE-2023-1502/README.md) | [alphaware-edit-customer](alphaware-edit-customer/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1505](../cve/CVE-2023-1505/README.md) | [ecommerce-set-discount](ecommerce-set-discount/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1556](../cve/CVE-2023-1556/README.md) | [judging-summary-results](judging-summary-results/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1559](../cve/CVE-2023-1559/README.md) | [storage-unit-save-user](storage-unit-save-user/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1561](../cve/CVE-2023-1561/README.md) | [online-hotel-add-room](online-hotel-add-room/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1567](../cve/CVE-2023-1567/README.md) | [study-center-assign](study-center-assign/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1569](../cve/CVE-2023-1569/README.md) | [ecommerce-root-user-edits](ecommerce-root-user-edits/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1591](../cve/CVE-2023-1591/README.md) | [question-paper-save-ruser](question-paper-save-ruser/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1593](../cve/CVE-2023-1593/README.md) | [question-paper-save-class](question-paper-save-class/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1608](../cve/CVE-2023-1608/README.md) | [crmeb-java-product-list](crmeb-java-product-list/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1609](../cve/CVE-2023-1609/README.md) | [crmeb-java-product-save](crmeb-java-product-save/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1688](../cve/CVE-2023-1688/README.md) | [earnings-tracker-save-expense](earnings-tracker-save-expense/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1689](../cve/CVE-2023-1689/README.md) | [earnings-tracker-save-earning](earnings-tracker-save-earning/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1718](../cve/CVE-2023-1718/README.md) | [bitrix-desktop-file-upload](bitrix-desktop-file-upload/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1734](../cve/CVE-2023-1734/README.md) | [young-entrepreneur-product-add](young-entrepreneur-product-add/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1736](../cve/CVE-2023-1736/README.md) | [young-entrepreneur-cart-add](young-entrepreneur-cart-add/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1738](../cve/CVE-2023-1738/README.md) | [young-entrepreneur-product-page](young-entrepreneur-product-page/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1739](../cve/CVE-2023-1739/README.md) | [beautiful-shopping-cart-upload](beautiful-shopping-cart-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1785](../cve/CVE-2023-1785/README.md) | [earnings-expenses-manage-user](earnings-expenses-manage-user/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1791](../cve/CVE-2023-1791/README.md) | [task-allocation-manage-user](task-allocation-manage-user/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1845](../cve/CVE-2023-1845/README.md) | [online-payroll-employee-row](online-payroll-employee-row/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1846](../cve/CVE-2023-1846/README.md) | [online-payroll-deduction-row](online-payroll-deduction-row/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1847](../cve/CVE-2023-1847/README.md) | [online-payroll-attendance](online-payroll-attendance/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1848](../cve/CVE-2023-1848/README.md) | [online-payroll-attendance-row](online-payroll-attendance-row/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1849](../cve/CVE-2023-1849/README.md) | [online-payroll-cash-advance-row](online-payroll-cash-advance-row/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1851](../cve/CVE-2023-1851/README.md) | [online-payroll-add-employee](online-payroll-add-employee/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1852](../cve/CVE-2023-1852/README.md) | [online-payroll-edit-deduction](online-payroll-edit-deduction/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1853](../cve/CVE-2023-1853/README.md) | [online-payroll-edit-employee](online-payroll-edit-employee/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1857](../cve/CVE-2023-1857/README.md) | [laptop-store-product-management](laptop-store-product-management/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1860](../cve/CVE-2023-1860/README.md) | [ixia-hawkeye-licenses](ixia-hawkeye-licenses/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1934](../cve/CVE-2023-1934/README.md) | [pnpscada-hit-log](pnpscada-hit-log/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1940](../cve/CVE-2023-1940/README.md) | [shopping-cart-delete-user](shopping-cart-delete-user/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1951](../cve/CVE-2023-1951/README.md) | [laptop-store-brand-admin](laptop-store-brand-admin/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1953](../cve/CVE-2023-1953/README.md) | [laptop-store-sales-index](laptop-store-sales-index/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1954](../cve/CVE-2023-1954/README.md) | [laptop-store-product-admin](laptop-store-product-admin/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1958](../cve/CVE-2023-1958/README.md) | [laptop-store-subcategory-delete](laptop-store-subcategory-delete/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1959](../cve/CVE-2023-1959/README.md) | [laptop-store-category-save](laptop-store-category-save/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1960](../cve/CVE-2023-1960/README.md) | [laptop-store-category-delete](laptop-store-category-delete/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1961](../cve/CVE-2023-1961/README.md) | [laptop-store-system-info](laptop-store-system-info/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1985](../cve/CVE-2023-1985/README.md) | [laptop-store-save-brand](laptop-store-save-brand/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1986](../cve/CVE-2023-1986/README.md) | [laptop-store-delete-order](laptop-store-delete-order/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1987](../cve/CVE-2023-1987/README.md) | [laptop-store-order-status](laptop-store-order-status/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-1988](../cve/CVE-2023-1988/README.md) | [laptop-store-brand-page](laptop-store-brand-page/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2092](../cve/CVE-2023-2092/README.md) | [vehicle-service-view](vehicle-service-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2094](../cve/CVE-2023-2094/README.md) | [vehicle-service-mechanic](vehicle-service-mechanic/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2095](../cve/CVE-2023-2095/README.md) | [vehicle-service-category](vehicle-service-category/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2096](../cve/CVE-2023-2096/README.md) | [vehicle-service-inventory](vehicle-service-inventory/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2100](../cve/CVE-2023-2100/README.md) | [vehicle-service-report-index](vehicle-service-report-index/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2108](../cve/CVE-2023-2108/README.md) | [judging-management-contestant-edit](judging-management-contestant-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2151](../cve/CVE-2023-2151/README.md) | [study-center-manage-student](study-center-manage-student/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2154](../cve/CVE-2023-2154/README.md) | [task-reminder-dispatch-view](task-reminder-dispatch-view/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2155](../cve/CVE-2023-2155/README.md) | [air-cargo-type-save](air-cargo-type-save/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2217](../cve/CVE-2023-2217/README.md) | [task-reminder-admin-reminders](task-reminder-admin-reminders/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2218](../cve/CVE-2023-2218/README.md) | [task-reminder-admin-users](task-reminder-admin-users/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2245](../cve/CVE-2023-2245/README.md) | [hansuncms-catchimage](hansuncms-catchimage/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2246](../cve/CVE-2023-2246/README.md) | [pizza-order-settings-save](pizza-order-settings-save/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-22884](../cve/CVE-2023-22884/README.md) | [airflow-mysql-provider-trigger-guard](airflow-mysql-provider-trigger-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 16 | 10 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-22894](../cve/CVE-2023-22894/README.md) | [strapi-admin-query-filter-guard](strapi-admin-query-filter-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2023-2293](../cve/CVE-2023-2293/README.md) | [purchase-order-item-saves](purchase-order-item-saves/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2299](../cve/CVE-2023-2299/README.md) | [vcita-booking-rest-auth](vcita-booking-rest-auth/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2303](../cve/CVE-2023-2303/README.md) | [vcita-contact-form-callback](vcita-contact-form-callback/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2345](../cve/CVE-2023-2345/README.md) | [service-provider-inquiry-delete](service-provider-inquiry-delete/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2346](../cve/CVE-2023-2346/README.md) | [service-provider-inquiry-view](service-provider-inquiry-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2348](../cve/CVE-2023-2348/README.md) | [service-provider-admin-users](service-provider-admin-users/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2363](../cve/CVE-2023-2363/README.md) | [resort-reservation-room-view](resort-reservation-room-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2364](../cve/CVE-2023-2364/README.md) | [resort-reservation-registration](resort-reservation-registration/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2365](../cve/CVE-2023-2365/README.md) | [faculty-evaluation-subject-delete](faculty-evaluation-subject-delete/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2366](../cve/CVE-2023-2366/README.md) | [faculty-evaluation-class-delete](faculty-evaluation-class-delete/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2367](../cve/CVE-2023-2367/README.md) | [faculty-evaluation-academic-settings](faculty-evaluation-academic-settings/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2368](../cve/CVE-2023-2368/README.md) | [faculty-evaluation-questionnaire](faculty-evaluation-questionnaire/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2372](../cve/CVE-2023-2372/README.md) | [dj-management-event-save](dj-management-event-save/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2397](../cve/CVE-2023-2397/README.md) | [mobile-comparison-field-saves](mobile-comparison-field-saves/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2405](../cve/CVE-2023-2405/README.md) | [vcita-crm-callback](vcita-crm-callback/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2408](../cve/CVE-2023-2408/README.md) | [ac-repair-service-view](ac-repair-service-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2409](../cve/CVE-2023-2409/README.md) | [ac-repair-admin-service-view](ac-repair-admin-service-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2410](../cve/CVE-2023-2410/README.md) | [ac-repair-booking-view](ac-repair-booking-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2411](../cve/CVE-2023-2411/README.md) | [ac-repair-inquiry-view](ac-repair-inquiry-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2412](../cve/CVE-2023-2412/README.md) | [ac-repair-user-management](ac-repair-user-management/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2413](../cve/CVE-2023-2413/README.md) | [ac-repair-booking-management](ac-repair-booking-management/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2520](../cve/CVE-2023-2520/README.md) | [caton-prime-ping](caton-prime-ping/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2523](../cve/CVE-2023-2523/README.md) | [weaver-eoffice-mobile-upload](weaver-eoffice-mobile-upload/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-25573](../cve/CVE-2023-25573/README.md) | [metersphere-jmeter-files](metersphere-jmeter-files/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2648](../cve/CVE-2023-2648/README.md) | [weaver-eoffice-uploadify](weaver-eoffice-uploadify/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2652](../cve/CVE-2023-2652/README.md) | [lost-found-item-deletions](lost-found-item-deletions/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2653](../cve/CVE-2023-2653/README.md) | [lost-found-item-index](lost-found-item-index/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2656](../cve/CVE-2023-2656/README.md) | [ac-repair-service-delete](ac-repair-service-delete/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2659](../cve/CVE-2023-2659/README.md) | [laptop-store-product-view](laptop-store-product-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2660](../cve/CVE-2023-2660/README.md) | [laptop-store-category-view](laptop-store-category-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2677](../cve/CVE-2023-2677/README.md) | [contact-tracing-establishments](contact-tracing-establishments/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2681](../cve/CVE-2023-2681/README.md) | [jorani-leave-validation](jorani-leave-validation/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2682](../cve/CVE-2023-2682/README.md) | [caton-live-ping](caton-live-ping/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-27479](../cve/CVE-2023-27479/README.md) | [xwiki-applications-panel-sheet](xwiki-applications-panel-sheet/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-27524](../cve/CVE-2023-27524/README.md) | [superset-session-forgery-guard](superset-session-forgery-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2023-2769](../cve/CVE-2023-2769/README.md) | [service-provider-delete-service](service-provider-delete-service/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2770](../cve/CVE-2023-2770/README.md) | [online-exam-kelasdosen-data](online-exam-kelasdosen-data/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2771](../cve/CVE-2023-2771/README.md) | [online-exam-jurusanmatkul-data](online-exam-jurusanmatkul-data/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2773](../cve/CVE-2023-2773/README.md) | [bus-dispatch-administrator-view](bus-dispatch-administrator-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2774](../cve/CVE-2023-2774/README.md) | [bus-dispatch-branch-view](bus-dispatch-branch-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2862](../cve/CVE-2023-2862/README.md) | [siteserver-stl-search](siteserver-stl-search/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2901](../cve/CVE-2023-2901/README.md) | [nfine-user-grid](nfine-user-grid/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2902](../cve/CVE-2023-2902/README.md) | [nfine-organization-tree](nfine-organization-tree/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2903](../cve/CVE-2023-2903/README.md) | [nfine-role-grid](nfine-role-grid/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-29193](../cve/CVE-2023-29193/README.md) | [spicedb-debug-command-line](spicedb-debug-command-line/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2951](../cve/CVE-2023-2951/README.md) | [bus-dispatch-delete](bus-dispatch-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-2962](../cve/CVE-2023-2962/README.md) | [faculty-evaluation-edit-user](faculty-evaluation-edit-user/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3015](../cve/CVE-2023-3015/README.md) | [vip-video-title](vip-video-title/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3018](../cve/CVE-2023-3018/README.md) | [lost-found-admin-user-list](lost-found-admin-user-list/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3029](../cve/CVE-2023-3029/README.md) | [pythagorean-note-deletion](pythagorean-note-deletion/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3059](../cve/CVE-2023-3059/README.md) | [sourcecodester-exam-s6-updates](sourcecodester-exam-s6-updates/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-30626](../cve/CVE-2023-30626/README.md) | [jellyfin-legacy-client-log](jellyfin-legacy-client-log/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-30854](../cve/CVE-2023-30854/README.md) | [avideo-clone-client](avideo-clone-client/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3120](../cve/CVE-2023-3120/README.md) | [service-provider-view-service](service-provider-view-service/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3121](../cve/CVE-2023-3121/README.md) | [dahua-parking-image-conversion](dahua-parking-image-conversion/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3145](../cve/CVE-2023-3145/README.md) | [online-forum-registration](online-forum-registration/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3183](../cve/CVE-2023-3183/README.md) | [performance-indicator-product-add](performance-indicator-product-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3184](../cve/CVE-2023-3184/README.md) | [sales-tracker-user-saves](sales-tracker-user-saves/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-32306](../cve/CVE-2023-32306/README.md) | [anuko-reports-post](anuko-reports-post/) | 6 | 2 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-32308](../cve/CVE-2023-32308/README.md) | [anuko-invoices-post](anuko-invoices-post/) | 6 | 2 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3305](../cve/CVE-2023-3305/README.md) | [cdata-user-config-save](cdata-user-config-save/) | 19 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3337](../cve/CVE-2023-3337/README.md) | [advanced-shopping-admin-registration](advanced-shopping-admin-registration/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3349](../cve/CVE-2023-3349/README.md) | [rps-2019-service-status](rps-2019-service-status/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-34105](../cve/CVE-2023-34105/README.md) | [srs-callback-snapshot-post](srs-callback-snapshot-post/) | 6 | 2 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-34446](../cve/CVE-2023-34446/README.md) | [itop-preferences](itop-preferences/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-34468](../cve/CVE-2023-34468/README.md) | [apache-nifi-h2-connection-url-code-injection-guard](apache-nifi-h2-connection-url-code-injection-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2023-35153](../cve/CVE-2023-35153/README.md) | [xwiki-appwithinminutes-class-edit](xwiki-appwithinminutes-class-edit/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3528](../cve/CVE-2023-3528/README.md) | [thinucms-category-page](thinucms-category-page/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3541](../cve/CVE-2023-3541/README.md) | [thinucms-author-posts](thinucms-author-posts/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3542](../cve/CVE-2023-3542/README.md) | [thinucms-contact-page](thinucms-contact-page/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3554](../cve/CVE-2023-3554/README.md) | [gz-forum-preview](gz-forum-preview/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3555](../cve/CVE-2023-3555/README.md) | [gz-vacation-rental-preview](gz-vacation-rental-preview/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3556](../cve/CVE-2023-3556/README.md) | [gz-car-listing-preview](gz-car-listing-preview/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3557](../cve/CVE-2023-3557/README.md) | [gz-property-listing-preview](gz-property-listing-preview/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3644](../cve/CVE-2023-3644/README.md) | [sourcecodester-provider-inquiry-saving](sourcecodester-provider-inquiry-saving/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3661](../cve/CVE-2023-3661/README.md) | [sourcecodester-ac-repair-inquiry-saving](sourcecodester-ac-repair-inquiry-saving/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3683](../cve/CVE-2023-3683/README.md) | [articart-item-search](articart-item-search/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3744](../cve/CVE-2023-3744/README.md) | [slims-image-scrape](slims-image-scrape/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-37470](../cve/CVE-2023-37470/README.md) | [metabase-database-configuration](metabase-database-configuration/) | 27 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-37477](../cve/CVE-2023-37477/README.md) | [onepanel-firewall-ip](onepanel-firewall-ip/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3753](../cve/CVE-2023-3753/README.md) | [creativeitem-mastery-browse](creativeitem-mastery-browse/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-37544](../cve/CVE-2023-37544/README.md) | [pulsar-websocket-pingpong-entry](pulsar-websocket-pingpong-entry/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3767](../cve/CVE-2023-3767/README.md) | [easyphp-settings-views](easyphp-settings-views/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-37895](../cve/CVE-2023-37895/README.md) | [jackrabbit-rmi-servlet](jackrabbit-rmi-servlet/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3792](../cve/CVE-2023-3792/README.md) | [beijing-netcon-status-test](beijing-netcon-status-test/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3797](../cve/CVE-2023-3797/README.md) | [gen-four-flood-plan-upload-updates](gen-four-flood-plan-upload-updates/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3798](../cve/CVE-2023-3798/README.md) | [chengdu-flood-editor-uploads](chengdu-flood-editor-uploads/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3802](../cve/CVE-2023-3802/README.md) | [chengdu-flood-ajax-uploads](chengdu-flood-ajax-uploads/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3804](../cve/CVE-2023-3804/README.md) | [chengdu-flood-file-handler](chengdu-flood-file-handler/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3830](../cve/CVE-2023-3830/README.md) | [sass-biller-company-store](sass-biller-company-store/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3836](../cve/CVE-2023-3836/README.md) | [dahua-park-point-icon](dahua-park-point-icon/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3852](../cve/CVE-2023-3852/README.md) | [openrapid-rapidcms-upload](openrapid-rapidcms-upload/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3855](../cve/CVE-2023-3855/README.md) | [jobseeker-result-script](jobseeker-result-script/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3856](../cve/CVE-2023-3856/README.md) | [phpscriptpoint-ecommerce-blog](phpscriptpoint-ecommerce-blog/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3857](../cve/CVE-2023-3857/README.md) | [phpscriptpoint-ecommerce-product](phpscriptpoint-ecommerce-product/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3860](../cve/CVE-2023-3860/README.md) | [insurance-page-script](insurance-page-script/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3861](../cve/CVE-2023-3861/README.md) | [insurance-search-page](insurance-search-page/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-38702](../cve/CVE-2023-38702/README.md) | [knowage-dossier-template-import](knowage-dossier-template-import/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3875](../cve/CVE-2023-3875/README.md) | [campcodes-salon-feedback-deletion](campcodes-salon-feedback-deletion/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-39349](../cve/CVE-2023-39349/README.md) | [sentry-user-token-collection](sentry-user-token-collection/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-39358](../cve/CVE-2023-39358/README.md) | [cacti-user-reports](cacti-user-reports/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-39359](../cve/CVE-2023-39359/README.md) | [cacti-graphs-page](cacti-graphs-page/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-39780](../cve/CVE-2023-39780/README.md) | [asus-rt-ax55-command-injection-via-start-apply-guard](asus-rt-ax55-command-injection-via-start-apply-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2023-3984](../cve/CVE-2023-3984/README.md) | [recipepoint-recipe-results](recipepoint-recipe-results/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3987](../cve/CVE-2023-3987/README.md) | [simple-mens-salon-user-management](simple-mens-salon-user-management/) | 15 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-3991](../cve/CVE-2023-3991/README.md) | [freshtomato-iperf-run](freshtomato-iperf-run/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-40017](../cve/CVE-2023-40017/README.md) | [geonode-proxy](geonode-proxy/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-40784](../cve/CVE-2023-40784/README.md) | [dedecms-module-make](dedecms-module-make/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-41314](../cve/CVE-2023-41314/README.md) | [doris-snapshot-and-logs](doris-snapshot-and-logs/) | 20 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4173](../cve/CVE-2023-4173/README.md) | [moostore-index-search](moostore-index-search/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4180](../cve/CVE-2023-4180/README.md) | [small-practices-login](small-practices-login/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4220](../cve/CVE-2023-4220/README.md) | [chamilo-big-upload](chamilo-big-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4223](../cve/CVE-2023-4223/README.md) | [chamilo-document-ajax](chamilo-document-ajax/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4224](../cve/CVE-2023-4224/README.md) | [chamilo-dropbox-ajax](chamilo-dropbox-ajax/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4225](../cve/CVE-2023-4225/README.md) | [chamilo-exercise-ajax](chamilo-exercise-ajax/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4226](../cve/CVE-2023-4226/README.md) | [chamilo-work-ajax](chamilo-work-ajax/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-43014](../cve/CVE-2023-43014/README.md) | [asset-management-user](asset-management-user/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-43478](../cve/CVE-2023-43478/README.md) | [telstra-lh1000-upload](telstra-lh1000-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-43662](../cve/CVE-2023-43662/README.md) | [shoko-image-path](shoko-image-path/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-43713](../cve/CVE-2023-43713/README.md) | [oscommerce-menu-add](oscommerce-menu-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-43739](../cve/CVE-2023-43739/README.md) | [book-store-project-cart](book-store-project-cart/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-43740](../cve/CVE-2023-43740/README.md) | [book-store-project-admin-edit](book-store-project-admin-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4414](../cve/CVE-2023-4414/README.md) | [byzoro-s85f-mail-log](byzoro-s85f-mail-log/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-44163](../cve/CVE-2023-44163/README.md) | [movie-ticket-search](movie-ticket-search/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4436](../cve/CVE-2023-4436/README.md) | [sourcecodester-inventory-edit-update](sourcecodester-inventory-edit-update/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4437](../cve/CVE-2023-4437/README.md) | [sourcecodester-inventory-sell-payment](sourcecodester-inventory-sell-payment/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4438](../cve/CVE-2023-4438/README.md) | [sourcecodester-inventory-sales-report](sourcecodester-inventory-sales-report/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-44393](../cve/CVE-2023-44393/README.md) | [piwigo-admin-new-plugins](piwigo-admin-new-plugins/) | 14 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4440](../cve/CVE-2023-4440/README.md) | [small-practice-appointment-root](small-practice-appointment-root/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4441](../cve/CVE-2023-4441/README.md) | [small-practice-patient-appointment](small-practice-patient-appointment/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4446](../cve/CVE-2023-4446/README.md) | [rapidcms-category-view](rapidcms-category-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4447](../cve/CVE-2023-4447/README.md) | [rapidcms-article-chat](rapidcms-article-chat/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-44480](../cve/CVE-2023-44480/README.md) | [projectworlds-leave-settings](projectworlds-leave-settings/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-44484](../cve/CVE-2023-44484/README.md) | [projectworlds-donation-registration-member](projectworlds-donation-registration-member/) | 20 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4449](../cve/CVE-2023-4449/README.md) | [sourcecodester-open-inventory-member](sourcecodester-open-inventory-member/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4491](../cve/CVE-2023-4491/README.md) | [easy-address-book-search](easy-address-book-search/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4492](../cve/CVE-2023-4492/README.md) | [easy-address-book-directory](easy-address-book-directory/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45015](../cve/CVE-2023-45015/README.md) | [projectworlds-bus-info](projectworlds-bus-info/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45115](../cve/CVE-2023-45115/README.md) | [projectworlds-exam-question-add](projectworlds-exam-question-add/) | 15 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45117](../cve/CVE-2023-45117/README.md) | [projectworlds-exam-quiz-removal](projectworlds-exam-quiz-removal/) | 15 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45120](../cve/CVE-2023-45120/README.md) | [projectworlds-exam-quiz-updates](projectworlds-exam-quiz-updates/) | 15 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45121](../cve/CVE-2023-45121/README.md) | [projectworlds-exam-quiz-add](projectworlds-exam-quiz-add/) | 15 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45203](../cve/CVE-2023-45203/README.md) | [projectworlds-exam-login](projectworlds-exam-login/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45323](../cve/CVE-2023-45323/README.md) | [projectworlds-food-item-add](projectworlds-food-item-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45325](../cve/CVE-2023-45325/README.md) | [projectworlds-food-user-add](projectworlds-food-user-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45334](../cve/CVE-2023-45334/README.md) | [projectworlds-food-order-edit](projectworlds-food-order-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45338](../cve/CVE-2023-45338/README.md) | [projectworlds-food-add-ticket](projectworlds-food-add-ticket/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4534](../cve/CVE-2023-4534/README.md) | [neomind-fusion-link](neomind-fusion-link/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45340](../cve/CVE-2023-45340/README.md) | [projectworlds-food-details](projectworlds-food-details/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45341](../cve/CVE-2023-45341/README.md) | [projectworlds-food-menu-router](projectworlds-food-menu-router/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45342](../cve/CVE-2023-45342/README.md) | [projectworlds-food-registration](projectworlds-food-registration/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45343](../cve/CVE-2023-45343/README.md) | [projectworlds-food-ticket-message](projectworlds-food-ticket-message/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45347](../cve/CVE-2023-45347/README.md) | [projectworlds-food-user-router](projectworlds-food-user-router/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4546](../cve/CVE-2023-4546/README.md) | [byzoro-s85f-licence](byzoro-s85f-licence/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4555](../cve/CVE-2023-4555/README.md) | [sourcecodester-inventory-supplier-data](sourcecodester-inventory-supplier-data/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4556](../cve/CVE-2023-4556/README.md) | [graduate-tracer-sexit](graduate-tracer-sexit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4557](../cve/CVE-2023-4557/README.md) | [sourcecodester-inventory-purchase-payment](sourcecodester-inventory-purchase-payment/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4558](../cve/CVE-2023-4558/README.md) | [sourcecodester-inventory-staff-data](sourcecodester-inventory-staff-data/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-45672](../cve/CVE-2023-45672/README.md) | [frigate-config-save](frigate-config-save/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4593](../cve/CVE-2023-4593/README.md) | [slmail-mailadmin-page](slmail-mailadmin-page/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4613](../cve/CVE-2023-4613/README.md) | [lg-led-assistant-settings-upload](lg-led-assistant-settings-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4614](../cve/CVE-2023-4614/README.md) | [lg-led-assistant-thumbnail-rc](lg-led-assistant-thumbnail-rc/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4615](../cve/CVE-2023-4615/README.md) | [lg-led-assistant-update-file](lg-led-assistant-update-file/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4616](../cve/CVE-2023-4616/README.md) | [lg-led-assistant-thumbnail](lg-led-assistant-thumbnail/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4634](../cve/CVE-2023-4634/README.md) | [media-library-stream-image](media-library-stream-image/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-46677](../cve/CVE-2023-46677/README.md) | [projectworlds-job-portal-signup](projectworlds-job-portal-signup/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-46730](../cve/CVE-2023-46730/README.md) | [groupoffice-api-upload](groupoffice-api-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-46785](../cve/CVE-2023-46785/README.md) | [projectworlds-matrimonial-partner-preferences](projectworlds-matrimonial-partner-preferences/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-46787](../cve/CVE-2023-46787/README.md) | [projectworlds-matrimonial-auth](projectworlds-matrimonial-auth/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4707](../cve/CVE-2023-4707/README.md) | [clcknshop-collection-page](clcknshop-collection-page/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4712](../cve/CVE-2023-4712/README.md) | [xintian-smart-table-roles](xintian-smart-table-roles/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4739](../cve/CVE-2023-4739/README.md) | [byzoro-s85f-os-update](byzoro-s85f-os-update/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4743](../cve/CVE-2023-4743/README.md) | [dreamer-ueditor-config](dreamer-ueditor-config/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-47637](../cve/CVE-2023-47637/README.md) | [pimcore-object-grid-proxy](pimcore-object-grid-proxy/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4769](../cve/CVE-2023-4769/README.md) | [desktop-central-smtp-config](desktop-central-smtp-config/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4844](../cve/CVE-2023-4844/README.md) | [simple-membership-club-edit](simple-membership-club-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4845](../cve/CVE-2023-4845/README.md) | [simple-membership-account-edit](simple-membership-account-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4846](../cve/CVE-2023-4846/README.md) | [simple-membership-member-removal](simple-membership-member-removal/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-48702](../cve/CVE-2023-48702/README.md) | [jellyfin-media-encoder-path](jellyfin-media-encoder-path/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4873](../cve/CVE-2023-4873/README.md) | [byzoro-s45f-import-export](byzoro-s45f-import-export/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-4939](../cve/CVE-2023-4939/README.md) | [salesmanago-callback-v3](salesmanago-callback-v3/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-49573](../cve/CVE-2023-49573/README.md) | [vx-search-enterprise-command-action](vx-search-enterprise-command-action/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-49574](../cve/CVE-2023-49574/README.md) | [vx-search-enterprise-add-job](vx-search-enterprise-add-job/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-49606](../cve/CVE-2023-49606/README.md) | [tinyproxy-connection-header-guard](tinyproxy-connection-header-guard/) | 5 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2023-5014](../cve/CVE-2023-5014/README.md) | [sakshi-food-category](sakshi-food-category/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-50291](../cve/CVE-2023-50291/README.md) | [solr-java-properties](solr-java-properties/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-50298](../cve/CVE-2023-50298/README.md) | [solr-streaming-expressions](solr-streaming-expressions/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5031](../cve/CVE-2023-5031/README.md) | [rapidcms-article-add](rapidcms-article-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5032](../cve/CVE-2023-5032/README.md) | [rapidcms-article-edit](rapidcms-article-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5033](../cve/CVE-2023-5033/README.md) | [rapidcms-category-edit](rapidcms-category-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5052](../cve/CVE-2023-5052/README.md) | [uniform-server-zero-phpinfo](uniform-server-zero-phpinfo/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5054](../cve/CVE-2023-5054/README.md) | [super-store-finder-mail](super-store-finder-mail/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5118](../cve/CVE-2023-5118/README.md) | [kofax-capture-annotation-post](kofax-capture-annotation-post/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5185](../cve/CVE-2023-5185/README.md) | [gym-management-profile-script](gym-management-profile-script/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5258](../cve/CVE-2023-5258/README.md) | [rapidcms-addgood](rapidcms-addgood/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5260](../cve/CVE-2023-5260/README.md) | [simple-membership-group](simple-membership-group/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5262](../cve/CVE-2023-5262/README.md) | [rapidcms-icon-upload](rapidcms-icon-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5270](../cve/CVE-2023-5270/README.md) | [best-courier-parcel-view](best-courier-parcel-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5273](../cve/CVE-2023-5273/README.md) | [best-courier-parcel-status](best-courier-parcel-status/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5276](../cve/CVE-2023-5276/README.md) | [engineers-portal-student-download](engineers-portal-student-download/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5277](../cve/CVE-2023-5277/README.md) | [engineers-portal-student-avatar](engineers-portal-student-avatar/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5279](../cve/CVE-2023-5279/README.md) | [engineers-portal-classmates](engineers-portal-classmates/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5280](../cve/CVE-2023-5280/README.md) | [engineers-portal-student-list](engineers-portal-student-list/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5281](../cve/CVE-2023-5281/README.md) | [engineers-portal-inbox-removal](engineers-portal-inbox-removal/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5282](../cve/CVE-2023-5282/README.md) | [engineers-portal-student-message](engineers-portal-student-message/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5284](../cve/CVE-2023-5284/README.md) | [engineers-portal-student-upload](engineers-portal-student-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5327](../cve/CVE-2023-5327/README.md) | [sato-cl4nx-directory](sato-cl4nx-directory/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-53902](../cve/CVE-2023-53902/README.md) | [websitebaker-media-delete-get](websitebaker-media-delete-get/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-53909](../cve/CVE-2023-53909/README.md) | [wbce-elfinder-connector](wbce-elfinder-connector/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-53910](../cve/CVE-2023-53910/README.md) | [wbce-wysiwyg-saves](wbce-wysiwyg-saves/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5423](../cve/CVE-2023-5423/README.md) | [sourcecodester-pizza-order-confirm](sourcecodester-pizza-order-confirm/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-54335](../cve/CVE-2023-54335/README.md) | [extplorer-login-bypass-and-php-upload-guard](extplorer-login-bypass-and-php-upload-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2023-54417](../cve/CVE-2023-54417/README.md) | [nuxt-vite-module-read-guard](nuxt-vite-module-read-guard/) | 14 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5490](../cve/CVE-2023-5490/README.md) | [byzoro-s45f-user-attestation](byzoro-s45f-user-attestation/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5491](../cve/CVE-2023-5491/README.md) | [byzoro-s45f-library-update](byzoro-s45f-library-update/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5492](../cve/CVE-2023-5492/README.md) | [byzoro-s45f-licence](byzoro-s45f-licence/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5493](../cve/CVE-2023-5493/README.md) | [byzoro-s45f-attestation-web](byzoro-s45f-attestation-web/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5494](../cve/CVE-2023-5494/README.md) | [byzoro-s45f-log-download](byzoro-s45f-log-download/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5497](../cve/CVE-2023-5497/README.md) | [tongda-welfare-delete](tongda-welfare-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5681](../cve/CVE-2023-5681/README.md) | [netentsec-asg-address-list](netentsec-asg-address-list/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5683](../cve/CVE-2023-5683/README.md) | [byzoro-s85f-config-import](byzoro-s85f-config-import/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5696](../cve/CVE-2023-5696/README.md) | [codeastro-banking-transfers](codeastro-banking-transfers/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5699](../cve/CVE-2023-5699/README.md) | [codeastro-banking-client-view](codeastro-banking-client-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5700](../cve/CVE-2023-5700/README.md) | [netentsec-asg-route-upload](netentsec-asg-route-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5780](../cve/CVE-2023-5780/README.md) | [tongda-flow-print-delete](tongda-flow-print-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5781](../cve/CVE-2023-5781/README.md) | [tongda-monitor-webmail-delete](tongda-monitor-webmail-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5783](../cve/CVE-2023-5783/README.md) | [tongda-flow-sort-delete](tongda-flow-sort-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5784](../cve/CVE-2023-5784/README.md) | [netentsec-ns-asg-firewall-upload](netentsec-ns-asg-firewall-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5785](../cve/CVE-2023-5785/README.md) | [netentsec-ns-asg-firewall-address-add](netentsec-ns-asg-firewall-address-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5790](../cve/CVE-2023-5790/README.md) | [file-manager-app-add-file](file-manager-app-add-file/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5791](../cve/CVE-2023-5791/README.md) | [sticky-notes-add](sticky-notes-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5792](../cve/CVE-2023-5792/README.md) | [sticky-notes-delete](sticky-notes-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5804](../cve/CVE-2023-5804/README.md) | [nipah-testing-login](nipah-testing-login/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5805](../cve/CVE-2023-5805/README.md) | [simple-real-estate-view](simple-real-estate-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5813](../cve/CVE-2023-5813/README.md) | [task-reminder-delete](task-reminder-delete/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5814](../cve/CVE-2023-5814/README.md) | [task-reminder-save](task-reminder-save/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5826](../cve/CVE-2023-5826/README.md) | [netentsec-ns-asg-online-users](netentsec-ns-asg-online-users/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5827](../cve/CVE-2023-5827/README.md) | [cti-monitoring-user-edit](cti-monitoring-user-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5836](../cve/CVE-2023-5836/README.md) | [task-reminder-user-delete](task-reminder-user-delete/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5918](../cve/CVE-2023-5918/README.md) | [sourcecodester-visitor-user-management](sourcecodester-visitor-user-management/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-5959](../cve/CVE-2023-5959/README.md) | [byzoro-s85f-login](byzoro-s85f-login/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6052](../cve/CVE-2023-6052/README.md) | [tongda-censor-module-delete](tongda-censor-module-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6053](../cve/CVE-2023-6053/README.md) | [tongda-censor-word-delete](tongda-censor-word-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6054](../cve/CVE-2023-6054/README.md) | [tongda-wiki-lock](tongda-wiki-lock/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6084](../cve/CVE-2023-6084/README.md) | [tongda-vehicle-checkup-delete](tongda-vehicle-checkup-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6100](../cve/CVE-2023-6100/README.md) | [maiwei-dictionary-items](maiwei-dictionary-items/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6102](../cve/CVE-2023-6102/README.md) | [maiwei-uploader-file-choose](maiwei-uploader-file-choose/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6276](../cve/CVE-2023-6276/README.md) | [tongda-wiki-ct-delete](tongda-wiki-ct-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6282](../cve/CVE-2023-6282/README.md) | [icehrm-file-upload-page](icehrm-file-upload-page/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6305](../cve/CVE-2023-6305/README.md) | [ample-inventory-suppliar-data](ample-inventory-suppliar-data/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6306](../cve/CVE-2023-6306/README.md) | [ample-inventory-member-data](ample-inventory-member-data/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6307](../cve/CVE-2023-6307/README.md) | [jimureport-image-download](jimureport-image-download/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6309](../cve/CVE-2023-6309/README.md) | [mosesdecoder-translation-results](mosesdecoder-translation-results/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6310](../cve/CVE-2023-6310/README.md) | [sourcecodester-loan-borrower-delete](sourcecodester-loan-borrower-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6412](../cve/CVE-2023-6412/README.md) | [voovi-photo](voovi-photo/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6413](../cve/CVE-2023-6413/README.md) | [voovi-photos](voovi-photos/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6414](../cve/CVE-2023-6414/README.md) | [voovi-perfil](voovi-perfil/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6415](../cve/CVE-2023-6415/README.md) | [voovi-signin](voovi-signin/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6418](../cve/CVE-2023-6418/README.md) | [voovi-video-page](voovi-video-page/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6419](../cve/CVE-2023-6419/README.md) | [voovi-profile-edit](voovi-profile-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6420](../cve/CVE-2023-6420/README.md) | [voovi-signup-two](voovi-signup-two/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6422](../cve/CVE-2023-6422/README.md) | [bigprof-clinic-patient-view](bigprof-clinic-patient-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6423](../cve/CVE-2023-6423/README.md) | [bigprof-clinic-events](bigprof-clinic-events/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6424](../cve/CVE-2023-6424/README.md) | [bigprof-clinic-symptoms](bigprof-clinic-symptoms/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6425](../cve/CVE-2023-6425/README.md) | [bigprof-clinic-medical-records](bigprof-clinic-medical-records/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6427](../cve/CVE-2023-6427/README.md) | [bigprof-invoicing-invoice-view](bigprof-invoicing-invoice-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6428](../cve/CVE-2023-6428/README.md) | [bigprof-invoicing-item-view](bigprof-invoicing-item-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6429](../cve/CVE-2023-6429/README.md) | [bigprof-invoicing-client-view](bigprof-invoicing-client-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6440](../cve/CVE-2023-6440/README.md) | [sourcecodester-borrower-add-book](sourcecodester-borrower-add-book/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6442](../cve/CVE-2023-6442/README.md) | [nipah-add-phlebotomist](nipah-add-phlebotomist/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6462](../cve/CVE-2023-6462/README.md) | [registration-login-delete-user](registration-login-delete-user/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6464](../cve/CVE-2023-6464/README.md) | [registration-login-add-user](registration-login-add-user/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6465](../cve/CVE-2023-6465/README.md) | [nipah-registered-user-testing](nipah-registered-user-testing/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6473](../cve/CVE-2023-6473/README.md) | [sourcecodester-online-quiz-take](sourcecodester-online-quiz-take/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6474](../cve/CVE-2023-6474/README.md) | [nipah-manage-phlebotomist](nipah-manage-phlebotomist/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6553](../cve/CVE-2023-6553/README.md) | [backup-migration-heart](backup-migration-heart/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6577](../cve/CVE-2023-6577/README.md) | [byzoro-patrolflow-mail-view](byzoro-patrolflow-mail-view/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6607](../cve/CVE-2023-6607/README.md) | [tongda-wiki-delete](tongda-wiki-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6608](../cve/CVE-2023-6608/README.md) | [tongda-notify-delete](tongda-notify-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6611](../cve/CVE-2023-6611/README.md) | [tongda-pad-email-delete](tongda-pad-email-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6617](../cve/CVE-2023-6617/README.md) | [student-attendance-requests](student-attendance-requests/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6619](../cve/CVE-2023-6619/README.md) | [student-attendance-class-modal](student-attendance-class-modal/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6648](../cve/CVE-2023-6648/README.md) | [nipah-testing-recovery](nipah-testing-recovery/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6650](../cve/CVE-2023-6650/README.md) | [simple-invoice-login](simple-invoice-login/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6651](../cve/CVE-2023-6651/README.md) | [codeprojects-matrimonial-auth](codeprojects-matrimonial-auth/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6652](../cve/CVE-2023-6652/README.md) | [matrimonial-site-registration](matrimonial-site-registration/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6657](../cve/CVE-2023-6657/README.md) | [student-attendance-student-modal](student-attendance-student-modal/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6658](../cve/CVE-2023-6658/README.md) | [student-attendance-save](student-attendance-save/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6767](../cve/CVE-2023-6767/README.md) | [wedding-guest-book-add](wedding-guest-book-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6774](../cve/CVE-2023-6774/README.md) | [codeastro-pos-account-register](codeastro-pos-account-register/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6775](../cve/CVE-2023-6775/README.md) | [codeastro-pos-item-controller](codeastro-pos-item-controller/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6885](../cve/CVE-2023-6885/README.md) | [tongda-oa-vote-delete](tongda-oa-vote-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6893](../cve/CVE-2023-6893/README.md) | [hikvision-intercom-record-export](hikvision-intercom-record-export/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6895](../cve/CVE-2023-6895/README.md) | [hikvision-intercom-ping](hikvision-intercom-ping/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6898](../cve/CVE-2023-6898/README.md) | [sourcecodester-best-courier-user-management](sourcecodester-best-courier-user-management/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6900](../cve/CVE-2023-6900/README.md) | [dashmachine-settings-file-delete](dashmachine-settings-file-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6901](../cve/CVE-2023-6901/README.md) | [stupid-simple-terminal-post](stupid-simple-terminal-post/) | 6 | 2 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6902](../cve/CVE-2023-6902/README.md) | [stupid-simple-file-upload](stupid-simple-file-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6903](../cve/CVE-2023-6903/README.md) | [ns-asg-single-login-submit](ns-asg-single-login-submit/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-6906](../cve/CVE-2023-6906/README.md) | [totolink-a7100ru-login-post](totolink-a7100ru-login-post/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7026](../cve/CVE-2023-7026/README.md) | [lightxun-iptv-template-upload](lightxun-iptv-template-upload/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7039](../cve/CVE-2023-7039/README.md) | [byzoro-s210-import-export](byzoro-s210-import-export/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7053](../cve/CVE-2023-7053/README.md) | [phpgurukul-notes-signup](phpgurukul-notes-signup/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7054](../cve/CVE-2023-7054/README.md) | [phpgurukul-notes-add](phpgurukul-notes-add/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7056](../cve/CVE-2023-7056/README.md) | [faculty-management-subjects](faculty-management-subjects/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7057](../cve/CVE-2023-7057/README.md) | [faculty-management-year-level](faculty-management-year-level/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7075](../cve/CVE-2023-7075/README.md) | [pos-inventory-checkout-page](pos-inventory-checkout-page/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7091](../cve/CVE-2023-7091/README.md) | [dreamer-cms-file-upload](dreamer-cms-file-upload/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7094](../cve/CVE-2023-7094/README.md) | [netentsec-protocol-archive](netentsec-protocol-archive/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7097](../cve/CVE-2023-7097/README.md) | [water-billing-new-bill](water-billing-new-bill/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7100](../cve/CVE-2023-7100/README.md) | [restaurant-booking-date-details](restaurant-booking-date-details/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7109](../cve/CVE-2023-7109/README.md) | [library-management-v2-admin-login](library-management-v2-admin-login/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7141](../cve/CVE-2023-7141/README.md) | [client-details-admin-updates](client-details-admin-updates/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7143](../cve/CVE-2023-7143/README.md) | [client-details-admin-registration](client-details-admin-registration/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7149](../cve/CVE-2023-7149/README.md) | [code-projects-qr-download](code-projects-qr-download/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7155](../cve/CVE-2023-7155/README.md) | [sourcecodester-inventory-product-edits](sourcecodester-inventory-product-edits/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7157](../cve/CVE-2023-7157/README.md) | [sourcecodester-inventory-sales-return-data](sourcecodester-inventory-sales-return-data/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2023-7209](../cve/CVE-2023-7209/README.md) | [uniway-router-device-reset](uniway-router-device-reset/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0182](../cve/CVE-2024-0182/README.md) | [sourcecodester-engineers-admin-signin](sourcecodester-engineers-admin-signin/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0191](../cve/CVE-2024-0191/README.md) | [rrj-engineer-upload-list](rrj-engineer-upload-list/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0264](../cve/CVE-2024-0264/README.md) | [clinic-queuing-login-registration](clinic-queuing-login-registration/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0302](../cve/CVE-2024-0302/README.md) | [iparking-vue-login](iparking-vue-login/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0306](../cve/CVE-2024-0306/README.md) | [kashipara-dynamic-lab-admin-login](kashipara-dynamic-lab-admin-login/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0405](../cve/CVE-2024-0405/README.md) | [burst-rest-analytics-comparison](burst-rest-analytics-comparison/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0460](../cve/CVE-2024-0460/README.md) | [faculty-management-student-print](faculty-management-student-print/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0468](../cve/CVE-2024-0468/README.md) | [fighting-cock-father-creation](fighting-cock-father-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0470](../cve/CVE-2024-0470/README.md) | [hr-integrated-credit-increase](hr-integrated-credit-increase/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0471](../cve/CVE-2024-0471/README.md) | [hr-integrated-credit-decrease](hr-integrated-credit-decrease/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0477](../cve/CVE-2024-0477/README.md) | [fighting-cock-deworming-updates](fighting-cock-deworming-updates/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0478](../cve/CVE-2024-0478/README.md) | [fighting-cock-record-edit-page](fighting-cock-record-edit-page/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0486](../cve/CVE-2024-0486/README.md) | [fighting-cock-add-con](fighting-cock-add-con/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0487](../cve/CVE-2024-0487/README.md) | [fighting-cock-vaccine-delete](fighting-cock-vaccine-delete/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0488](../cve/CVE-2024-0488/README.md) | [fighting-cock-new-feed](fighting-cock-new-feed/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0489](../cve/CVE-2024-0489/README.md) | [fighting-cock-record-edits](fighting-cock-record-edits/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0531](../cve/CVE-2024-0531/README.md) | [tenda-a15-black-rule](tenda-a15-black-rule/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0532](../cve/CVE-2024-0532/README.md) | [tenda-a15-wifi-extra](tenda-a15-wifi-extra/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0534](../cve/CVE-2024-0534/README.md) | [tenda-a15-online-device-name](tenda-a15-online-device-name/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0535](../cve/CVE-2024-0535/README.md) | [tenda-pa6-port-mapping](tenda-pa6-port-mapping/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0545](../cve/CVE-2024-0545/README.md) | [rise-manager-signin](rise-manager-signin/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0554](../cve/CVE-2024-0554/README.md) | [full-compass-wic1200-ir-learning](full-compass-wic1200-ir-learning/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0784](../cve/CVE-2024-0784/README.md) | [hongmaple-octopus-role-list](hongmaple-octopus-role-list/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0890](../cve/CVE-2024-0890/README.md) | [hongmaple-octopus-department-edit](hongmaple-octopus-department-edit/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0920](../cve/CVE-2024-0920/README.md) | [trendnet-tew822dre-ping](trendnet-tew822dre-ping/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0938](../cve/CVE-2024-0938/README.md) | [tongda-oa-inbox-webmail-delete](tongda-oa-inbox-webmail-delete/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0939](../cve/CVE-2024-0939/README.md) | [byzoro-s210-tool-upload](byzoro-s210-tool-upload/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0990](../cve/CVE-2024-0990/README.md) | [tenda-i6-auto-ping](tenda-i6-auto-ping/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0991](../cve/CVE-2024-0991/README.md) | [tenda-i6-setcfm](tenda-i6-setcfm/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0992](../cve/CVE-2024-0992/README.md) | [tenda-i6-wifi-ssid](tenda-i6-wifi-ssid/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0993](../cve/CVE-2024-0993/README.md) | [tenda-i6-wifi-mac-filter](tenda-i6-wifi-mac-filter/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0994](../cve/CVE-2024-0994/README.md) | [tenda-w6-setcfm](tenda-w6-setcfm/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0995](../cve/CVE-2024-0995/README.md) | [tenda-w6-wifi-ssid](tenda-w6-wifi-ssid/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-0996](../cve/CVE-2024-0996/README.md) | [tenda-i9-setcfm](tenda-i9-setcfm/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-1005](../cve/CVE-2024-1005/README.md) | [noderp-runtime-log-tree](noderp-runtime-log-tree/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-1009](../cve/CVE-2024-1009/README.md) | [sourcecodester-employee-management-admin-login](sourcecodester-employee-management-admin-login/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-10286](../cve/CVE-2024-10286/README.md) | [localserver-testmail](localserver-testmail/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-10287](../cve/CVE-2024-10287/README.md) | [localserver-forgot-password](localserver-forgot-password/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-10288](../cve/CVE-2024-10288/README.md) | [localserver-subscribe-list](localserver-subscribe-list/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-10289](../cve/CVE-2024-10289/README.md) | [localserver-manage-subscription](localserver-manage-subscription/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-10585](../cve/CVE-2024-10585/README.md) | [infinitewp-debugging-chart](infinitewp-debugging-chart/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-11275](../cve/CVE-2024-11275/README.md) | [timetics-rest-customers](timetics-rest-customers/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-12025](../cve/CVE-2024-12025/README.md) | [collapsing-categories-lookup](collapsing-categories-lookup/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-12041](../cve/CVE-2024-12041/README.md) | [directorist-user-collection](directorist-user-collection/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-12264](../cve/CVE-2024-12264/README.md) | [payu-commercepro-token-and-shipping-actions](payu-commercepro-token-and-shipping-actions/) | 20 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-12265](../cve/CVE-2024-12265/README.md) | [depay-woocommerce-debug](depay-woocommerce-debug/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-12315](../cve/CVE-2024-12315/README.md) | [smack-uci-export-files](smack-uci-export-files/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-1252](../cve/CVE-2024-1252/README.md) | [tongda-oa-duty-deletion](tongda-oa-duty-deletion/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-1269](../cve/CVE-2024-1269/README.md) | [product-management-suppliers](product-management-suppliers/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-13109](../cve/CVE-2024-13109/README.md) | [yunfan-examination-documentation](yunfan-examination-documentation/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-13567](../cve/CVE-2024-13567/README.md) | [awesome-support-attachments](awesome-support-attachments/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-13568](../cve/CVE-2024-13568/README.md) | [fluent-support-attachment-directory](fluent-support-attachment-directory/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-13600](../cve/CVE-2024-13600/README.md) | [majestic-support-uploads](majestic-support-uploads/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-13604](../cve/CVE-2024-13604/README.md) | [kb-support-attachments](kb-support-attachments/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-13606](../cve/CVE-2024-13606/README.md) | [js-help-desk-uploads](js-help-desk-uploads/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-13611](../cve/CVE-2024-13611/README.md) | [better-messages-attachment-directory](better-messages-attachment-directory/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-13640](../cve/CVE-2024-13640/README.md) | [wcdn-invoice-directory](wcdn-invoice-directory/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-13641](../cve/CVE-2024-13641/README.md) | [woo-refund-attachment-directory](woo-refund-attachment-directory/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-13796](../cve/CVE-2024-13796/README.md) | [post-grid-user-list](post-grid-user-list/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-1704](../cve/CVE-2024-1704/README.md) | [crmeb-system-crud](crmeb-system-crud/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-21574](../cve/CVE-2024-21574/README.md) | [comfyui-manager-node-install](comfyui-manager-node-install/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-21575](../cve/CVE-2024-21575/README.md) | [comfyui-impact-pack-temp-upload](comfyui-impact-pack-temp-upload/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23831](../cve/CVE-2024-23831/README.md) | [ledgersmb-setup-access](ledgersmb-setup-access/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23855](../cve/CVE-2024-23855/README.md) | [cups-easy-tax-code-changes](cups-easy-tax-code-changes/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23856](../cve/CVE-2024-23856/README.md) | [cups-easy-item-listings](cups-easy-item-listings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23857](../cve/CVE-2024-23857/README.md) | [cups-easy-goods-receipt-line-creation](cups-easy-goods-receipt-line-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23858](../cve/CVE-2024-23858/README.md) | [cups-easy-stock-issuance-line-creation](cups-easy-stock-issuance-line-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23859](../cve/CVE-2024-23859/README.md) | [cups-easy-tax-structure-line-creation](cups-easy-tax-structure-line-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23860](../cve/CVE-2024-23860/README.md) | [cups-easy-currency-listings](cups-easy-currency-listings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23861](../cve/CVE-2024-23861/README.md) | [cups-easy-unit-of-measurement-creation](cups-easy-unit-of-measurement-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23862](../cve/CVE-2024-23862/README.md) | [cups-easy-goods-receipt-details](cups-easy-goods-receipt-details/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23863](../cve/CVE-2024-23863/README.md) | [cups-easy-tax-structure-details](cups-easy-tax-structure-details/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23864](../cve/CVE-2024-23864/README.md) | [cups-easy-country-listings](cups-easy-country-listings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23865](../cve/CVE-2024-23865/README.md) | [cups-easy-tax-structure-listings](cups-easy-tax-structure-listings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23866](../cve/CVE-2024-23866/README.md) | [cups-easy-country-creation](cups-easy-country-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23867](../cve/CVE-2024-23867/README.md) | [cups-easy-state-creation](cups-easy-state-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23868](../cve/CVE-2024-23868/README.md) | [cups-easy-goods-receipt-listings](cups-easy-goods-receipt-listings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23869](../cve/CVE-2024-23869/README.md) | [cups-easy-stock-issuance-printing](cups-easy-stock-issuance-printing/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23870](../cve/CVE-2024-23870/README.md) | [cups-easy-stock-issuance-listings](cups-easy-stock-issuance-listings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23871](../cve/CVE-2024-23871/README.md) | [cups-easy-unit-of-measurement-changes](cups-easy-unit-of-measurement-changes/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23872](../cve/CVE-2024-23872/README.md) | [cups-easy-location-changes](cups-easy-location-changes/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23873](../cve/CVE-2024-23873/README.md) | [cups-easy-currency-changes](cups-easy-currency-changes/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23874](../cve/CVE-2024-23874/README.md) | [cups-easy-company-changes](cups-easy-company-changes/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23875](../cve/CVE-2024-23875/README.md) | [cups-easy-stock-issuance-details](cups-easy-stock-issuance-details/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23876](../cve/CVE-2024-23876/README.md) | [cups-easy-tax-structure-creation](cups-easy-tax-structure-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23877](../cve/CVE-2024-23877/README.md) | [cups-easy-currency-creation](cups-easy-currency-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23878](../cve/CVE-2024-23878/README.md) | [cups-easy-goods-receipt-printing](cups-easy-goods-receipt-printing/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23879](../cve/CVE-2024-23879/README.md) | [cups-easy-state-changes](cups-easy-state-changes/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23880](../cve/CVE-2024-23880/README.md) | [cups-easy-tax-code-listings](cups-easy-tax-code-listings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23881](../cve/CVE-2024-23881/README.md) | [cups-easy-state-listings](cups-easy-state-listings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23882](../cve/CVE-2024-23882/README.md) | [cups-easy-tax-code-creation](cups-easy-tax-code-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23883](../cve/CVE-2024-23883/README.md) | [cups-easy-tax-structure-changes](cups-easy-tax-structure-changes/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23884](../cve/CVE-2024-23884/README.md) | [cups-easy-goods-receipt-changes](cups-easy-goods-receipt-changes/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23885](../cve/CVE-2024-23885/README.md) | [cups-easy-country-changes](cups-easy-country-changes/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23886](../cve/CVE-2024-23886/README.md) | [cups-easy-item-changes](cups-easy-item-changes/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23887](../cve/CVE-2024-23887/README.md) | [cups-easy-goods-receipt-creation](cups-easy-goods-receipt-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23888](../cve/CVE-2024-23888/README.md) | [cups-easy-stock-transaction-listings](cups-easy-stock-transaction-listings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23889](../cve/CVE-2024-23889/README.md) | [cups-easy-item-group-creation](cups-easy-item-group-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23890](../cve/CVE-2024-23890/README.md) | [cups-easy-item-lookup-dialogs](cups-easy-item-lookup-dialogs/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23891](../cve/CVE-2024-23891/README.md) | [cups-easy-item-creation](cups-easy-item-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23892](../cve/CVE-2024-23892/README.md) | [cups-easy-cost-center-creation](cups-easy-cost-center-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23893](../cve/CVE-2024-23893/README.md) | [cups-easy-cost-center-changes](cups-easy-cost-center-changes/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23894](../cve/CVE-2024-23894/README.md) | [cups-easy-stock-issuance-creation](cups-easy-stock-issuance-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23895](../cve/CVE-2024-23895/README.md) | [cups-easy-location-creation](cups-easy-location-creation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23896](../cve/CVE-2024-23896/README.md) | [cups-easy-stock-page-access](cups-easy-stock-page-access/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-23897](../cve/CVE-2024-23897/README.md) | [jenkins-cli-file-read-guard](jenkins-cli-file-read-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-24919](../cve/CVE-2024-24919/README.md) | [check-point-file-access-path-guard](check-point-file-access-path-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-2782](../cve/CVE-2024-2782/README.md) | [fluent-forms-global-settings](fluent-forms-global-settings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-29221](../cve/CVE-2024-29221/README.md) | [mattermost-current-user-teams](mattermost-current-user-teams/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-3688](../cve/CVE-2024-3688/README.md) | [four-faith-rmp-device-info-list](four-faith-rmp-device-info-list/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-3737](../cve/CVE-2024-3737/README.md) | [nginxwebui-www-add](nginxwebui-www-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-42000](../cve/CVE-2024-42000/README.md) | [mattermost-channel-collection](mattermost-channel-collection/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-43035](../cve/CVE-2024-43035/README.md) | [fonoster-sound-tts-files](fonoster-sound-tts-files/) | 29 | 14 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-4336](../cve/CVE-2024-4336/README.md) | [adive-admin-tables-add](adive-admin-tables-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-4337](../cve/CVE-2024-4337/README.md) | [adive-admin-navigation-add](adive-admin-navigation-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-43710](../cve/CVE-2024-43710/README.md) | [kibana-fleet-health-checks](kibana-fleet-health-checks/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-4653](../cve/CVE-2024-4653/README.md) | [bluenet-xds-out-index](bluenet-xds-out-index/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-47261](../cve/CVE-2024-47261/README.md) | [axis-overlay-image-upload](axis-overlay-image-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-5186](../cve/CVE-2024-5186/README.md) | [privategpt-ssrf-via-file-upload-guard](privategpt-ssrf-via-file-upload-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-5196](../cve/CVE-2024-5196/README.md) | [arris-vap2500-command-injection-guard](arris-vap2500-command-injection-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-5204](../cve/CVE-2024-5204/README.md) | [swiss-toolkit-admin-auth-bypass-guard](swiss-toolkit-admin-auth-bypass-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-5205](../cve/CVE-2024-5205/README.md) | [videojs-html5-shortcode-xss-guard](videojs-html5-shortcode-xss-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-5218](../cve/CVE-2024-5218/README.md) | [reviews-rating-xss-via-upload-guard](reviews-rating-xss-via-upload-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-5220](../cve/CVE-2024-5220/README.md) | [nd-shortcodes-xss-via-uploader-guard](nd-shortcodes-xss-via-uploader-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-5221](../cve/CVE-2024-5221/README.md) | [qi-blocks-xss-via-uploader-guard](qi-blocks-xss-via-uploader-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-5223](../cve/CVE-2024-5223/README.md) | **Do not deploy.** [postx-xss-via-file-upload-guard](postx-xss-via-file-upload-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-5225](../cve/CVE-2024-5225/README.md) | [litellm-sqli-via-spend-logs-guard](litellm-sqli-via-spend-logs-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-5227](../cve/CVE-2024-5227/README.md) | [tp-link-pptp-vpn-command-injection-guard](tp-link-pptp-vpn-command-injection-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | blocked |
| [CVE-2024-5229](../cve/CVE-2024-5229/README.md) | [primary-addon-for-elementor-stored-xss-guard](primary-addon-for-elementor-stored-xss-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-5273](../cve/CVE-2024-5273/README.md) | [report-info-path-traversal-file-read-guard](report-info-path-traversal-file-read-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2024-52972](../cve/CVE-2024-52972/README.md) | [kibana-metrics-snapshots](kibana-metrics-snapshots/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-5350](../cve/CVE-2024-5350/README.md) | [aj-report-page-list](aj-report-page-list/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-55585](../cve/CVE-2024-55585/README.md) | [mops-reset-password](mops-reset-password/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-58275](../cve/CVE-2024-58275/README.md) | [easywall-port-saves](easywall-port-saves/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-58309](../cve/CVE-2024-58309/README.md) | [xbtitfm-shout-edits](xbtitfm-shout-edits/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-58312](../cve/CVE-2024-58312/README.md) | [xbtitfm-nfo-generation](xbtitfm-nfo-generation/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-58353](../cve/CVE-2024-58353/README.md) | [cal-booking-views-pause](cal-booking-views-pause/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-58394](../cve/CVE-2024-58394/README.md) | [retool-image-proxy-pause](retool-image-proxy-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-58405](../cve/CVE-2024-58405/README.md) | [zipline-new-registration-pause](zipline-new-registration-pause/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-8160](../cve/CVE-2024-8160/README.md) | [axis-ftp-diagnostic](axis-ftp-diagnostic/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-8165](../cve/CVE-2024-8165/README.md) | [beikeshop-file-export](beikeshop-file-export/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2024-8772](../cve/CVE-2024-8772/README.md) | [axis-managed-overlay-images](axis-managed-overlay-images/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-0868](../cve/CVE-2025-0868/README.md) | [docsgpt-remote](docsgpt-remote/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-10105](../cve/CVE-2025-10105/README.md) | [chancms-article-searches](chancms-article-searches/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-10106](../cve/CVE-2025-10106/README.md) | [chancms-collection-searches](chancms-collection-searches/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-10211](../cve/CVE-2025-10211/README.md) | [chancms-article-retrieval-by-collector](chancms-article-retrieval-by-collector/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-10342](../cve/CVE-2025-10342/README.md) | [perfex-subscription-create](perfex-subscription-create/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-10343](../cve/CVE-2025-10343/README.md) | [perfex-expense-post](perfex-expense-post/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-10545](../cve/CVE-2025-10545/README.md) | [mattermost-channel-members](mattermost-channel-members/) | 16 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-10732](../cve/CVE-2025-10732/README.md) | [sureforms-global-settings](sureforms-global-settings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-10989](../cve/CVE-2025-10989/README.md) | [ruoyi-role-select-all](ruoyi-role-select-all/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11046](../cve/CVE-2025-11046/README.md) | [weknora-initial-embedding-test](weknora-initial-embedding-test/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11146](../cve/CVE-2025-11146/README.md) | [apt-cacher-ng-report-reads](apt-cacher-ng-report-reads/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11201](../cve/CVE-2025-11201/README.md) | [mlflow-artifact-path-traversal-guard](mlflow-artifact-path-traversal-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2025-11244](../cve/CVE-2025-11244/README.md) | [password-protected-client-fields](password-protected-client-fields/) | 15 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11308](../cve/CVE-2025-11308/README.md) | [baggage360-addon-messages](baggage360-addon-messages/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11448](../cve/CVE-2025-11448/README.md) | [envira-bulk-convert](envira-bulk-convert/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11451](../cve/CVE-2025-11451/README.md) | [auto-amazon-links-unit-loading](auto-amazon-links-unit-loading/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11455](../cve/CVE-2025-11455/README.md) | [perfect-images-replacement-pause](perfect-images-replacement-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11504](../cve/CVE-2025-11504/README.md) | [quickcreator-public-file](quickcreator-public-file/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11510](../cve/CVE-2025-11510/README.md) | [filebird-data-wipe](filebird-data-wipe/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11517](../cve/CVE-2025-11517/README.md) | [event-tickets-free-orders](event-tickets-free-orders/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11519](../cve/CVE-2025-11519/README.md) | [optimole-move-image](optimole-move-image/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1154](../cve/CVE-2025-1154/README.md) | [xxyopen-novel-book-search](xxyopen-novel-book-search/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11653](../cve/CVE-2025-11653/README.md) | [utt-2620g-ntp](utt-2620g-ntp/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11734](../cve/CVE-2025-11734/README.md) | [aioseo-link-checker-post-delete](aioseo-link-checker-post-delete/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11749](../cve/CVE-2025-11749/README.md) | [ai-engine-mcp-root](ai-engine-mcp-root/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11794](../cve/CVE-2025-11794/README.md) | [mattermost-member-verification](mattermost-member-verification/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11890](../cve/CVE-2025-11890/README.md) | [payeer-woo-callback](payeer-woo-callback/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11908](../cve/CVE-2025-11908/README.md) | [crocus-file-directory-upload](crocus-file-directory-upload/) | 19 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11909](../cve/CVE-2025-11909/README.md) | [crocus-last-repair-query](crocus-last-repair-query/) | 19 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11910](../cve/CVE-2025-11910/README.md) | [crocus-memory-state-query](crocus-memory-state-query/) | 19 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11911](../cve/CVE-2025-11911/README.md) | [crocus-device-fault-query](crocus-device-fault-query/) | 19 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11912](../cve/CVE-2025-11912/README.md) | [crocus-device-state-query](crocus-device-state-query/) | 19 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11913](../cve/CVE-2025-11913/README.md) | [crocus-service-download](crocus-service-download/) | 19 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-11914](../cve/CVE-2025-11914/README.md) | [crocus-device-report-download](crocus-device-report-download/) | 19 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12030](../cve/CVE-2025-12030/README.md) | [acf-rest-item](acf-rest-item/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12042](../cve/CVE-2025-12042/README.md) | [course-booking-csv-export](course-booking-csv-export/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12094](../cve/CVE-2025-12094/README.md) | [oopspam-source-fields](oopspam-source-fields/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12129](../cve/CVE-2025-12129/README.md) | [cubewp-post-query](cubewp-post-query/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12130](../cve/CVE-2025-12130/README.md) | [wc-vendors-product-removals](wc-vendors-product-removals/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12136](../cve/CVE-2025-12136/README.md) | [real-cookie-banner-scanner](real-cookie-banner-scanner/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12399](../cve/CVE-2025-12399/README.md) | [alex-reservations-file-upload](alex-reservations-file-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12421](../cve/CVE-2025-12421/README.md) | [mattermost-sso-code-exchanges](mattermost-sso-code-exchanges/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12559](../cve/CVE-2025-12559/README.md) | [mattermost-common-team-reads](mattermost-common-team-reads/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12574](../cve/CVE-2025-12574/README.md) | [listar-place-removals](listar-place-removals/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12577](../cve/CVE-2025-12577/README.md) | [listar-place-saves](listar-place-saves/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12633](../cve/CVE-2025-12633/README.md) | [bookit-stripe-return](bookit-stripe-return/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12655](../cve/CVE-2025-12655/README.md) | [hippoo-save-callbacks](hippoo-save-callbacks/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12777](../cve/CVE-2025-12777/README.md) | [yith-wishlist-lists](yith-wishlist-lists/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12809](../cve/CVE-2025-12809/README.md) | [dokan-wholesale-register](dokan-wholesale-register/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12847](../cve/CVE-2025-12847/README.md) | [aioseo-image-generation](aioseo-image-generation/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12923](../cve/CVE-2025-12923/README.md) | [chestnutcms-download](chestnutcms-download/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12980](../cve/CVE-2025-12980/README.md) | [postx-dynamic-content](postx-dynamic-content/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-12999](../cve/CVE-2025-12999/README.md) | [openvsx-forwarded-base](openvsx-forwarded-base/) | 17 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-13092](../cve/CVE-2025-13092/README.md) | [devs-crm-attendance](devs-crm-attendance/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-13093](../cve/CVE-2025-13093/README.md) | [devs-crm-bulk-update](devs-crm-bulk-update/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-13114](../cve/CVE-2025-13114/README.md) | [mall-swarm-cart-attribute](mall-swarm-cart-attribute/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-13187](../cve/CVE-2025-13187/README.md) | [intelbras-icip-user-access](intelbras-icip-user-access/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-13419](../cve/CVE-2025-13419/README.md) | [guest-posting-revert](guest-posting-revert/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-13443](../cve/CVE-2025-13443/README.md) | [mall-member-history-removal](mall-member-history-removal/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-13666](../cve/CVE-2025-13666/README.md) | [helloprint-completion-callbacks](helloprint-completion-callbacks/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-13694](../cve/CVE-2025-13694/README.md) | [aa-block-country-forwarding](aa-block-country-forwarding/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-13750](../cve/CVE-2025-13750/README.md) | [webp-converter-regeneration](webp-converter-regeneration/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-13864](../cve/CVE-2025-13864/README.md) | [breeze-cache-clearing](breeze-cache-clearing/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-13879](../cve/CVE-2025-13879/README.md) | [solidserver-ipam-section-list](solidserver-ipam-section-list/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-14016](../cve/CVE-2025-14016/README.md) | [mall-swarm-reading-history-removals](mall-swarm-reading-history-removals/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-14078](../cve/CVE-2025-14078/README.md) | [paygent-check](paygent-check/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-14230](../cve/CVE-2025-14230/README.md) | [daily-time-recording-payroll-additions](daily-time-recording-payroll-additions/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-14348](../cve/CVE-2025-14348/README.md) | [wemail-user-field](wemail-user-field/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-14384](../cve/CVE-2025-14384/README.md) | [aioseo-credit-check](aioseo-credit-check/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-14441](../cve/CVE-2025-14441/README.md) | [popupkit-subscriber-delete](popupkit-subscriber-delete/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1447](../cve/CVE-2025-1447/README.md) | [pigeon-imgproxy](pigeon-imgproxy/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-14574](../cve/CVE-2025-14574/README.md) | [wedocs-rest-settings](wedocs-rest-settings/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-14609](../cve/CVE-2025-14609/README.md) | [wise-analytics-report](wise-analytics-report/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-14692](../cve/CVE-2025-14692/README.md) | [mayan-edms-auth-page](mayan-edms-auth-page/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-14799](../cve/CVE-2025-14799/README.md) | [brevo-disconnect](brevo-disconnect/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-14977](../cve/CVE-2025-14977/README.md) | [dokan-settings](dokan-settings/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-15115](../cve/CVE-2025-15115/README.md) | [petlibro-third-login](petlibro-third-login/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1548](../cve/CVE-2025-1548/README.md) | [dreamer-archives-edit](dreamer-archives-edit/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-15501](../cve/CVE-2025-15501/README.md) | [sangfor-protocol-command](sangfor-protocol-command/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-15503](../cve/CVE-2025-15503/README.md) | [sangfor-common-version-page](sangfor-common-version-page/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1565](../cve/CVE-2025-1565/README.md) | [mayosis-core-remote-downloads](mayosis-core-remote-downloads/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1608](../cve/CVE-2025-1608/README.md) | [lb-link-ac1900-password](lb-link-ac1900-password/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1609](../cve/CVE-2025-1609/README.md) | [lb-link-ac1900-command](lb-link-ac1900-command/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1610](../cve/CVE-2025-1610/README.md) | [lb-link-ac1900-blacklist](lb-link-ac1900-blacklist/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1645](../cve/CVE-2025-1645/README.md) | [benner-connecta-user-edit](benner-connecta-user-edit/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1676](../cve/CVE-2025-1676/README.md) | [hzmanyun-pdf-conversion](hzmanyun-pdf-conversion/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1743](../cve/CVE-2025-1743/README.md) | [pichome-textviewer](pichome-textviewer/) | 19 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1751](../cve/CVE-2025-1751/README.md) | [ciges-appointment-lock](ciges-appointment-lock/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-1845](../cve/CVE-2025-1845/README.md) | [esafenet-dsm-exam-pdf](esafenet-dsm-exam-pdf/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-2040](../cve/CVE-2025-2040/README.md) | [ruoyi-vue-pro-bpm-deploy](ruoyi-vue-pro-bpm-deploy/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-2127](../cve/CVE-2025-2127/README.md) | [jux-real-estate-sidebar-listings](jux-real-estate-sidebar-listings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-2219](../cve/CVE-2025-2219/README.md) | [lovecards-image-upload](lovecards-image-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-24016](../cve/CVE-2025-24016/README.md) | **Do not deploy.** [wazuh-server-api-deserialization-guard](wazuh-server-api-deserialization-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2025-24813](../cve/CVE-2025-24813/README.md) | [tomcat-partial-put-path-guard](tomcat-partial-put-path-guard/) | 12 | 4 | passed | pending | both decisions | passed | unmeasured | blocked |
| [CVE-2025-24866](../cve/CVE-2025-24866/README.md) | [mattermost-audit-list](mattermost-audit-list/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-2706](../cve/CVE-2025-2706/README.md) | [digiwin-erp-editor-images](digiwin-erp-editor-images/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-2714](../cve/CVE-2025-2714/README.md) | [jux-real-estate-agent-add](jux-real-estate-agent-add/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-27538](../cve/CVE-2025-27538/README.md) | [mattermost-mfa-updates](mattermost-mfa-updates/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-27579](../cve/CVE-2025-27579/README.md) | [esp-miner-system-settings](esp-miner-system-settings/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-28137](../cve/CVE-2025-28137/README.md) | [totolink-a810r-command-injection-guard](totolink-a810r-command-injection-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | blocked |
| [CVE-2025-2841](../cve/CVE-2025-2841/README.md) | [cart66-cloud-phpinfo](cart66-cloud-phpinfo/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-2881](../cve/CVE-2025-2881/README.md) | [developer-toolbar-phpinfo](developer-toolbar-phpinfo/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-2882](../cve/CVE-2025-2882/README.md) | [greenpay-phpinfo](greenpay-phpinfo/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-29927](../cve/CVE-2025-29927/README.md) | [Source](../cve/CVE-2025-29927/http-request-filter/src/lib.rs) · Held. The listener does not authorize edits to this application header. | 0 | 0 | unavailable | unavailable | unmeasured | unmeasured | compile only | pending |
| [CVE-2025-2997](../cve/CVE-2025-2997/README.md) | [youkefu-url-resource](youkefu-url-resource/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-31161](../cve/CVE-2025-31161/README.md) | [crushftp-admin-takeover-via-session-injection-guard](crushftp-admin-takeover-via-session-injection-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2025-3214](../cve/CVE-2025-3214/README.md) | [jfinal-cms-template-read](jfinal-cms-template-read/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-32432](../cve/CVE-2025-32432/README.md) | [craft-cms-remote-code-execution-guard](craft-cms-remote-code-execution-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2025-32896](../cve/CVE-2025-32896/README.md) | [seatunnel-hazelcast-job-submit](seatunnel-hazelcast-job-submit/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3369](../cve/CVE-2025-3369/README.md) | [novel-plus-friend-links](novel-plus-friend-links/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-34328](../cve/CVE-2025-34328/README.md) | [audiocodes-ivr-script](audiocodes-ivr-script/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-34329](../cve/CVE-2025-34329/README.md) | [audiocodes-backup-upload](audiocodes-backup-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-34330](../cve/CVE-2025-34330/README.md) | [audiocodes-ivr-prompt-upload](audiocodes-ivr-prompt-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-34331](../cve/CVE-2025-34331/README.md) | [audiocodes-download](audiocodes-download/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-34334](../cve/CVE-2025-34334/README.md) | [audiocodes-fax-test](audiocodes-fax-test/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-34335](../cve/CVE-2025-34335/README.md) | [audiocodes-activate-license](audiocodes-activate-license/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3558](../cve/CVE-2025-3558/README.md) | [uzy-mall-user-images](uzy-mall-user-images/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3613](../cve/CVE-2025-3613/README.md) | [graphytics-visualization](graphytics-visualization/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3652](../cve/CVE-2025-3652/README.md) | [petlibro-device-audio](petlibro-device-audio/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3654](../cve/CVE-2025-3654/README.md) | [petlibro-bound-devices](petlibro-bound-devices/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3660](../cve/CVE-2025-3660/README.md) | [petlibro-pet-details](petlibro-pet-details/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3676](../cve/CVE-2025-3676/README.md) | [novel-plus-front-book-search](novel-plus-front-book-search/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3758](../cve/CVE-2025-3758/README.md) | [wf2220-configuration-reads](wf2220-configuration-reads/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3759](../cve/CVE-2025-3759/README.md) | [wf2220-configuration-changes](wf2220-configuration-changes/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-37736](../cve/CVE-2025-37736/README.md) | [elastic-ece-service-account-changes](elastic-ece-service-account-changes/) | 27 | 15 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3774](../cve/CVE-2025-3774/README.md) | [wise-chat-forwarded-for](wise-chat-forwarded-for/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3856](../cve/CVE-2025-3856/README.md) | [novel-plus-paginated-book-search](novel-plus-paginated-book-search/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3913](../cve/CVE-2025-3913/README.md) | [mattermost-team-privacy](mattermost-team-privacy/) | 16 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-3965](../cve/CVE-2025-3965/README.md) | [paicoding-article-app-submissions](paicoding-article-app-submissions/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40635](../cve/CVE-2025-40635/README.md) | [comerzzia-sales-orchestrator-logins](comerzzia-sales-orchestrator-logins/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40677](../cve/CVE-2025-40677/README.md) | [summar-directory-submissions](summar-directory-submissions/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40678](../cve/CVE-2025-40678/README.md) | [summar-absence-submissions](summar-absence-submissions/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40681](../cve/CVE-2025-40681/README.md) | [xcally-omnichannel-login](xcally-omnichannel-login/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40701](../cve/CVE-2025-40701/README.md) | [soteshop-ad-check](soteshop-ad-check/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40702](../cve/CVE-2025-40702/README.md) | [openatlas-file-submissions](openatlas-file-submissions/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40703](../cve/CVE-2025-40703/README.md) | [openatlas-group-submissions](openatlas-group-submissions/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40704](../cve/CVE-2025-40704/README.md) | [openatlas-edition-submissions](openatlas-edition-submissions/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40705](../cve/CVE-2025-40705/README.md) | [openatlas-acquisition-submissions](openatlas-acquisition-submissions/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40706](../cve/CVE-2025-40706/README.md) | [openatlas-source-submissions](openatlas-source-submissions/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40707](../cve/CVE-2025-40707/README.md) | [openatlas-place-submissions](openatlas-place-submissions/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40708](../cve/CVE-2025-40708/README.md) | [openatlas-event-submissions](openatlas-event-submissions/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-40709](../cve/CVE-2025-40709/README.md) | [openatlas-person-submissions](openatlas-person-submissions/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41032](../cve/CVE-2025-41032/README.md) | [apprain-administrator-additions](apprain-administrator-additions/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41033](../cve/CVE-2025-41033/README.md) | [apprain-dynamic-page-creations](apprain-dynamic-page-creations/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41035](../cve/CVE-2025-41035/README.md) | [apprain-common-download](apprain-common-download/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41036](../cve/CVE-2025-41036/README.md) | [apprain-administrator-account-edits](apprain-administrator-account-edits/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41037](../cve/CVE-2025-41037/README.md) | [apprain-file-manager](apprain-file-manager/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41038](../cve/CVE-2025-41038/README.md) | [apprain-group-additions](apprain-group-additions/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41039](../cve/CVE-2025-41039/README.md) | [apprain-administrator-option-changes](apprain-administrator-option-changes/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41040](../cve/CVE-2025-41040/README.md) | [apprain-lipsum-language-xml](apprain-lipsum-language-xml/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41041](../cve/CVE-2025-41041/README.md) | [apprain-default-language-xml](apprain-default-language-xml/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41042](../cve/CVE-2025-41042/README.md) | [apprain-email-template-additions](apprain-email-template-additions/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41043](../cve/CVE-2025-41043/README.md) | [apprain-report-management](apprain-report-management/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41045](../cve/CVE-2025-41045/README.md) | [apprain-ethical-configuration](apprain-ethical-configuration/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41046](../cve/CVE-2025-41046/README.md) | [apprain-grid-960-addon-updates](apprain-grid-960-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41047](../cve/CVE-2025-41047/README.md) | [apprain-ace-addon-updates](apprain-ace-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41048](../cve/CVE-2025-41048/README.md) | [apprain-admin-addon-updates](apprain-admin-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41049](../cve/CVE-2025-41049/README.md) | [apprain-appform-addon-updates](apprain-appform-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41050](../cve/CVE-2025-41050/README.md) | [apprain-base-libs-addon-updates](apprain-base-libs-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41051](../cve/CVE-2025-41051/README.md) | [apprain-bootstrap-addon-updates](apprain-bootstrap-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41052](../cve/CVE-2025-41052/README.md) | [apprain-canvasjs-addon-updates](apprain-canvasjs-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41053](../cve/CVE-2025-41053/README.md) | [apprain-commonresource-addon-updates](apprain-commonresource-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41054](../cve/CVE-2025-41054/README.md) | [apprain-cycle-addon-updates](apprain-cycle-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41055](../cve/CVE-2025-41055/README.md) | [apprain-dialogs-addon-updates](apprain-dialogs-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41056](../cve/CVE-2025-41056/README.md) | [apprain-hysontable-addon-updates](apprain-hysontable-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41057](../cve/CVE-2025-41057/README.md) | [apprain-rich-text-editor-addon-updates](apprain-rich-text-editor-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41058](../cve/CVE-2025-41058/README.md) | [apprain-row-manager-addon-updates](apprain-row-manager-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41059](../cve/CVE-2025-41059/README.md) | [apprain-tablesorter-addon-updates](apprain-tablesorter-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41060](../cve/CVE-2025-41060/README.md) | [apprain-tree-addon-updates](apprain-tree-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41061](../cve/CVE-2025-41061/README.md) | [apprain-uploadify-addon-updates](apprain-uploadify-addon-updates/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41062](../cve/CVE-2025-41062/README.md) | [apprain-developer-addon-listings](apprain-developer-addon-listings/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41063](../cve/CVE-2025-41063/README.md) | [apprain-developer-database-logs](apprain-developer-database-logs/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41066](../cve/CVE-2025-41066/README.md) | [horde-attachment](horde-attachment/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41074](../cve/CVE-2025-41074/README.md) | [limesurvey-opt-out](limesurvey-opt-out/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41075](../cve/CVE-2025-41075/README.md) | [limesurvey-opt-in](limesurvey-opt-in/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41085](../cve/CVE-2025-41085/README.md) | [apidog-avatar-submissions](apidog-avatar-submissions/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-4128](../cve/CVE-2025-4128/README.md) | [mattermost-team-details](mattermost-team-details/) | 16 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41347](../cve/CVE-2025-41347/README.md) | [winplus-file-upload-post](winplus-file-upload-post/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41348](../cve/CVE-2025-41348/README.md) | [winplus-getacumper-post](winplus-getacumper-post/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41350](../cve/CVE-2025-41350/README.md) | [winplus-savesoldoc-post](winplus-savesoldoc-post/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41423](../cve/CVE-2025-41423/README.md) | [mattermost-playbooks-ignore-thread-operations](mattermost-playbooks-ignore-thread-operations/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-41443](../cve/CVE-2025-41443/README.md) | [mattermost-team-channel-ids](mattermost-team-channel-ids/) | 16 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-43717](../cve/CVE-2025-43717/README.md) | [pear-http-request2-network-test-scripts](pear-http-request2-network-test-scripts/) | 20 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-43867](../cve/CVE-2025-43867/README.md) | [johnson-controls-fx-server-file-access-guard](johnson-controls-fx-server-file-access-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2025-43874](../cve/CVE-2025-43874/README.md) | [johnson-controls-istar-command-input-guard](johnson-controls-istar-command-input-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2025-4573](../cve/CVE-2025-4573/README.md) | [mattermost-ldap-group-link-put](mattermost-ldap-group-link-put/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-47870](../cve/CVE-2025-47870/README.md) | [mattermost-team-restore-submissions](mattermost-team-restore-submissions/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-4795](../cve/CVE-2025-4795/README.md) | [schoolcms-article-saves](schoolcms-article-saves/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-5127](../cve/CVE-2025-5127/README.md) | [flir-ax8-prod](flir-ax8-prod/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-5181](../cve/CVE-2025-5181/README.md) | [vacation-rental-update-listing](vacation-rental-update-listing/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-5325](../cve/CVE-2025-5325/README.md) | [zhilink-adp-rfa-service-test](zhilink-adp-rfa-service-test/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-5326](../cve/CVE-2025-5326/README.md) | [zhilink-adp-wechat-token](zhilink-adp-wechat-token/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-53602](../cve/CVE-2025-53602/README.md) | [zipkin-actuator-heapdump](zipkin-actuator-heapdump/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-53971](../cve/CVE-2025-53971/README.md) | [mattermost-team-membership-scheme-changes](mattermost-team-membership-scheme-changes/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-5493](../cve/CVE-2025-5493/README.md) | [baison-json-by-control](baison-json-by-control/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-5509](../cve/CVE-2025-5509/README.md) | [shiyi-blog-upload](shiyi-blog-upload/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-5510](../cve/CVE-2025-5510/README.md) | [shiyi-blog-article-optimize](shiyi-blog-article-optimize/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-5513](../cve/CVE-2025-5513/README.md) | [shiyi-blog-add-comment](shiyi-blog-add-comment/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-55673](../cve/CVE-2025-55673/README.md) | [superset-chart-data](superset-chart-data/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-55675](../cve/CVE-2025-55675/README.md) | [superset-datasource-explore](superset-datasource-explore/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-55702](../cve/CVE-2025-55702/README.md) | [traffic-server-expect-field-pause](traffic-server-expect-field-pause/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-59377](../cve/CVE-2025-59377/README.md) | [kubernetes-mcp-kubectl](kubernetes-mcp-kubectl/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-60021](../cve/CVE-2025-60021/README.md) | [apache-brpc-heap-service-command-guard](apache-brpc-heap-service-command-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2025-6005](../cve/CVE-2025-6005/README.md) | [like-girl-admin-about](like-girl-admin-about/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6006](../cve/CVE-2025-6006/README.md) | [like-girl-admin-image-update](like-girl-admin-image-update/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6007](../cve/CVE-2025-6007/README.md) | [like-girl-admin-copy](like-girl-admin-copy/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6008](../cve/CVE-2025-6008/README.md) | [like-girl-admin-image-add](like-girl-admin-image-add/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6009](../cve/CVE-2025-6009/README.md) | [like-girl-admin-ip-add](like-girl-admin-ip-add/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-61624](../cve/CVE-2025-61624/README.md) | [fortios-cli-file-path-guard](fortios-cli-file-path-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2025-6173](../cve/CVE-2025-6173/README.md) | [qloapps-admin-product-lookup](qloapps-admin-product-lookup/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6187](../cve/CVE-2025-6187/README.md) | [bsecure-order-info](bsecure-order-info/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6214](../cve/CVE-2025-6214/README.md) | [omnishop-user-delete](omnishop-user-delete/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6215](../cve/CVE-2025-6215/README.md) | [omnishop-user-registration](omnishop-user-registration/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6267](../cve/CVE-2025-6267/README.md) | [zhilink-adp-barcode-detail](zhilink-adp-barcode-detail/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-62690](../cve/CVE-2025-62690/README.md) | [mattermost-error-page](mattermost-error-page/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6700](../cve/CVE-2025-6700/README.md) | [xxlsso-login-page](xxlsso-login-page/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6701](../cve/CVE-2025-6701/README.md) | [xxlsso-login-processing](xxlsso-login-processing/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6702](../cve/CVE-2025-6702/README.md) | [litemall-comment-post](litemall-comment-post/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6772](../cve/CVE-2025-6772/README.md) | [dbgpt-awel-import](dbgpt-awel-import/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6792](../cve/CVE-2025-6792/README.md) | [wpguppy-lite-channel-authorizations](wpguppy-lite-channel-authorizations/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-6855](../cve/CVE-2025-6855/README.md) | [langchain-chatchat-file-handler](langchain-chatchat-file-handler/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-69240](../cve/CVE-2025-69240/README.md) | [raytha-forwarded-host](raytha-forwarded-host/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-69985](../cve/CVE-2025-69985/README.md) | [fuxa-referer-authentication-guard](fuxa-referer-authentication-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2025-71458](../cve/CVE-2025-71458/README.md) | [fts-monitoring-link-info-pause](fts-monitoring-link-info-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-71460](../cve/CVE-2025-71460/README.md) | [zipline-file-transactions-pause](zipline-file-transactions-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7401](../cve/CVE-2025-7401/README.md) | [wordpress-age-verification-tunnel](wordpress-age-verification-tunnel/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7441](../cve/CVE-2025-7441/README.md) | [storychief-webhook](storychief-webhook/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7443](../cve/CVE-2025-7443/README.md) | [berqwp-javascript-cache-store](berqwp-javascript-cache-store/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7575](../cve/CVE-2025-7575/README.md) | [wikidocs-submit](wikidocs-submit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7641](../cve/CVE-2025-7641/README.md) | [nextgen-assistant-control](nextgen-assistant-control/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7664](../cve/CVE-2025-7664/README.md) | [al-pack-activation](al-pack-activation/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7873](../cve/CVE-2025-7873/README.md) | [metacrm-mcc-login](metacrm-mcc-login/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7874](../cve/CVE-2025-7874/README.md) | [metacrm-environment](metacrm-environment/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7875](../cve/CVE-2025-7875/README.md) | [metacrm-debug-page](metacrm-debug-page/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7876](../cve/CVE-2025-7876/README.md) | [metacrm-download](metacrm-download/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7877](../cve/CVE-2025-7877/README.md) | [metacrm-send-file](metacrm-send-file/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7878](../cve/CVE-2025-7878/README.md) | [metacrm-secondary-upload](metacrm-secondary-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7879](../cve/CVE-2025-7879/README.md) | [metacrm-mobile-upload](metacrm-mobile-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-7880](../cve/CVE-2025-7880/README.md) | [metacrm-send-sms](metacrm-send-sms/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-8110](../cve/CVE-2025-8110/README.md) | [gogs-contents-symlink-guard](gogs-contents-symlink-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2025-8226](../cve/CVE-2025-8226/README.md) | [chancms-sysapp-find](chancms-sysapp-find/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-8227](../cve/CVE-2025-8227/README.md) | [chancms-collect-article](chancms-collect-article/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-8228](../cve/CVE-2025-8228/README.md) | [chancms-collect-pages](chancms-collect-pages/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-8528](../cve/CVE-2025-8528/README.md) | [xboot-permission-menu](xboot-permission-menu/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-8806](../cve/CVE-2025-8806/README.md) | [adp-office-tree](adp-office-tree/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-8847](../cve/CVE-2025-8847/README.md) | [ruoyi-system-notice-edit](ruoyi-system-notice-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-9151](../cve/CVE-2025-9151/README.md) | [thrivex-blog-web-configuration](thrivex-blog-web-configuration/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-9603](../cve/CVE-2025-9603/README.md) | [telesquare-lan-configuration-operations](telesquare-lan-configuration-operations/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-9842](../cve/CVE-2025-9842/README.md) | [das-parking-operator-searches](das-parking-operator-searches/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-9843](../cve/CVE-2025-9843/README.md) | [das-parking-operator-listings](das-parking-operator-listings/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2025-9936](../cve/CVE-2025-9936/README.md) | [fuyang-platform-ad-listings](fuyang-platform-ad-listings/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-0300](../cve/CVE-2026-0300/README.md) | [pan-os-globalprotect-captive-portal-guard](pan-os-globalprotect-captive-portal-guard/) | 10 | 3 | passed | pending | both decisions | passed | unmeasured | blocked |
| [CVE-2026-0322](../cve/CVE-2026-0322/README.md) | [pan-os-management-interface-root-code-execution-guard](pan-os-management-interface-root-code-execution-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-0342](../cve/CVE-2026-0342/README.md) | **Do not deploy.** [Source](../cve/CVE-2026-0342/http-request-filter/src/lib.rs) · Use the HTTP/3 producer and semantic tests. A body marker cannot verify the identity provider's signature. | 0 | 0 | unavailable | unavailable | unmeasured | unmeasured | compile only | blocked |
| [CVE-2026-0692](../cve/CVE-2026-0692/README.md) | [bluesnap-client-addresses](bluesnap-client-addresses/) | 18 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-0717](../cve/CVE-2026-0717/README.md) | [lottiefiles-settings](lottiefiles-settings/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-0807](../cve/CVE-2026-0807/README.md) | [frontis-proxy-endpoints](frontis-proxy-endpoints/) | 17 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-0997](../cve/CVE-2026-0997/README.md) | [mattermost-zoom-channel-preferences](mattermost-zoom-channel-preferences/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-100109](../cve/CVE-2026-100109/README.md) | [security-for-woocommerce-unauth-admin-creation-guard](security-for-woocommerce-unauth-admin-creation-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-10023](../cve/CVE-2026-10023/README.md) | [dokan-orders-dashboard-pause](dokan-orders-dashboard-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-100624](../cve/CVE-2026-100624/README.md) | [capgo-build-upload](capgo-build-upload/) | 21 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-100626](../cve/CVE-2026-100626/README.md) | [capgo-app-updates](capgo-app-updates/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-100628](../cve/CVE-2026-100628/README.md) | [capgo-api-key-creation](capgo-api-key-creation/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-100629](../cve/CVE-2026-100629/README.md) | [capgo-role-binding-update](capgo-role-binding-update/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-100849](../cve/CVE-2026-100849/README.md) | [azuracast-webhook-tests](azuracast-webhook-tests/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-100851](../cve/CVE-2026-100851/README.md) | [azuracast-vue-profile](azuracast-vue-profile/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-100859](../cve/CVE-2026-100859/README.md) | [heym-connection-tests](heym-connection-tests/) | 13 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-102265](../cve/CVE-2026-102265/README.md) | [pyjwt-deeply-nested-token-header-guard](pyjwt-deeply-nested-token-header-guard/) | 20 | 5 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-102657](../cve/CVE-2026-102657/README.md) | [esm-sh-encoded-path-guard](esm-sh-encoded-path-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-102764](../cve/CVE-2026-102764/README.md) | [beyondtrust-file-operation-origin-guard](beyondtrust-file-operation-origin-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-102895](../cve/CVE-2026-102895/README.md) | [gpustack-source-ip-header-guard](gpustack-source-ip-header-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-103026](../cve/CVE-2026-103026/README.md) | [paymenter-livewire-confirmed-action-guard](paymenter-livewire-confirmed-action-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-103057](../cve/CVE-2026-103057/README.md) | [aisoc-internal-events](aisoc-internal-events/) | 17 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-103422](../cve/CVE-2026-103422/README.md) | [anycomment-subscription-pause](anycomment-subscription-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-103663](../cve/CVE-2026-103663/README.md) | [ollama-model-pull-pause](ollama-model-pull-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-103886](../cve/CVE-2026-103886/README.md) | [app-builder-rest-login-guard](app-builder-rest-login-guard/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-104129](../cve/CVE-2026-104129/README.md) | [prest-groupby-sql-injection-guard](prest-groupby-sql-injection-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-104286](../cve/CVE-2026-104286/README.md) | [fortimail-file-write-via-web-request-traversal-guard](fortimail-file-write-via-web-request-traversal-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-104440](../cve/CVE-2026-104440/README.md) | [yeswiki-bazarlist](yeswiki-bazarlist/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-104461](../cve/CVE-2026-104461/README.md) | [yeswiki-form-entry-post](yeswiki-form-entry-post/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-104935](../cve/CVE-2026-104935/README.md) | [ivanti-connect-secure-certificate-guard](ivanti-connect-secure-certificate-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-105000](../cve/CVE-2026-105000/README.md) | [mine-cloudvod-sms-login-pause](mine-cloudvod-sms-login-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-105123](../cve/CVE-2026-105123/README.md) | [wcms-media-changes](wcms-media-changes/) | 18 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-105133](../cve/CVE-2026-105133/README.md) | [ahsaycbs-api-password-check-guard](ahsaycbs-api-password-check-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-105134](../cve/CVE-2026-105134/README.md) | [ahsaycbs-replication-receiver-command-guard](ahsaycbs-replication-receiver-command-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-105159](../cve/CVE-2026-105159/README.md) | [langbot-media-cache-pause](langbot-media-cache-pause/) | 14 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-105205](../cve/CVE-2026-105205/README.md) | [siyuan-docinfo-post](siyuan-docinfo-post/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-105396](../cve/CVE-2026-105396/README.md) | [heym-forwarded-host](heym-forwarded-host/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-10580](../cve/CVE-2026-10580/README.md) | [hippoo-rest-extension-pause](hippoo-rest-extension-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-105931](../cve/CVE-2026-105931/README.md) | [pulsar-transaction-admin-pause](pulsar-transaction-admin-pause/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-105932](../cve/CVE-2026-105932/README.md) | [pulsar-nonpersistent-entry-filter-pause](pulsar-nonpersistent-entry-filter-pause/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-105934](../cve/CVE-2026-105934/README.md) | [pulsar-topic-truncate-pause](pulsar-topic-truncate-pause/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-105936](../cve/CVE-2026-105936/README.md) | [pulsar-function-connector-catalog-pause](pulsar-function-connector-catalog-pause/) | 10 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-105948](../cve/CVE-2026-105948/README.md) | [octopus-server-rbac-bypass-guard](octopus-server-rbac-bypass-guard/) | 7 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-106023](../cve/CVE-2026-106023/README.md) | [apache-mod-md-request-guard](apache-mod-md-request-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-106042](../cve/CVE-2026-106042/README.md) | [xtraction-connector-redirect-guard](xtraction-connector-redirect-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-106075](../cve/CVE-2026-106075/README.md) | [rocketchat-message-posts](rocketchat-message-posts/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-106931](../cve/CVE-2026-106931/README.md) | [siteguard-server-command-input-guard](siteguard-server-command-input-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | blocked |
| [CVE-2026-107412](../cve/CVE-2026-107412/README.md) | [netscaler-gateway-request-guard](netscaler-gateway-request-guard/) | 9 | 3 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-107415](../cve/CVE-2026-107415/README.md) | [netscaler-email-otp-request-guard](netscaler-email-otp-request-guard/) | 5 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-107656](../cve/CVE-2026-107656/README.md) | [fortisandbox-alternate-route-authentication-guard](fortisandbox-alternate-route-authentication-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-107659](../cve/CVE-2026-107659/README.md) | [modula-gallery-settings-pause](modula-gallery-settings-pause/) | 18 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-107743](../cve/CVE-2026-107743/README.md) | [mapster-mapmaker-save-pause](mapster-mapmaker-save-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-107950](../cve/CVE-2026-107950/README.md) | [hcl-commerce-storefront-xxe-guard](hcl-commerce-storefront-xxe-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-108555](../cve/CVE-2026-108555/README.md) | [pairdrop-client-address](pairdrop-client-address/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-108695](../cve/CVE-2026-108695/README.md) | [multivendorx-settings-write](multivendorx-settings-write/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-108850](../cve/CVE-2026-108850/README.md) | [company-research-pdf](company-research-pdf/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-108853](../cve/CVE-2026-108853/README.md) | [wanwu-app-delete](wanwu-app-delete/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-108854](../cve/CVE-2026-108854/README.md) | [wanwu-key-delete](wanwu-key-delete/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-109119](../cve/CVE-2026-109119/README.md) | [rdiffweb-user-post-pause](rdiffweb-user-post-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-109163](../cve/CVE-2026-109163/README.md) | [apache-mod-vhost-alias-host-header-guard](apache-mod-vhost-alias-host-header-guard/) · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals) | 14 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-109326](../cve/CVE-2026-109326/README.md) | [grav-repository-metadata](grav-repository-metadata/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-109327](../cve/CVE-2026-109327/README.md) | [admidio-redirect-script](admidio-redirect-script/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-109384](../cve/CVE-2026-109384/README.md) | [ivyforms-form-submission-pause](ivyforms-form-submission-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-109516](../cve/CVE-2026-109516/README.md) | [woo-telegram-main-pause](woo-telegram-main-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-109586](../cve/CVE-2026-109586/README.md) | [wp-staging-path-routing-guard](wp-staging-path-routing-guard/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-109959](../cve/CVE-2026-109959/README.md) | [espocrm-note-item-pause](espocrm-note-item-pause/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110107](../cve/CVE-2026-110107/README.md) | [ruoyi-cloud-social-unlock-pause](ruoyi-cloud-social-unlock-pause/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110108](../cve/CVE-2026-110108/README.md) | [matecloud-admin-storage-pause](matecloud-admin-storage-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110109](../cve/CVE-2026-110109/README.md) | [jetlinks-codec-management-pause](jetlinks-codec-management-pause/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110115](../cve/CVE-2026-110115/README.md) | [risesoft-stream-file-pause](risesoft-stream-file-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110116](../cve/CVE-2026-110116/README.md) | [risesoft-store-file-pause](risesoft-store-file-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110118](../cve/CVE-2026-110118/README.md) | [workflow-button-operation-pause](workflow-button-operation-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110126](../cve/CVE-2026-110126/README.md) | [waynboot-address-item-pause](waynboot-address-item-pause/) | 28 | 13 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110127](../cve/CVE-2026-110127/README.md) | [waynboot-cart-item-pause](waynboot-cart-item-pause/) | 28 | 13 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110178](../cve/CVE-2026-110178/README.md) | [contextforge-public-tool-ownership-guard](contextforge-public-tool-ownership-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110194](../cve/CVE-2026-110194/README.md) | [contextforge-tool-url-guard](contextforge-tool-url-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-110212](../cve/CVE-2026-110212/README.md) | [fusion-video-upload-pause](fusion-video-upload-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110214](../cve/CVE-2026-110214/README.md) | [snowy-file-download-pause](snowy-file-download-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110230](../cve/CVE-2026-110230/README.md) | [xbackbone-vanity-pause](xbackbone-vanity-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110264](../cve/CVE-2026-110264/README.md) | [gitlab-regex-compiler-input-guard](gitlab-regex-compiler-input-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-110279](../cve/CVE-2026-110279/README.md) | [contextforge-upstream-authorization-header-guard](contextforge-upstream-authorization-header-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110337](../cve/CVE-2026-110337/README.md) | [strava-datasource-resource-pause](strava-datasource-resource-pause/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110447](../cve/CVE-2026-110447/README.md) | [collabora-code-proxy-command-guard](collabora-code-proxy-command-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-110617](../cve/CVE-2026-110617/README.md) | [werss-export-download-pause](werss-export-download-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110723](../cve/CVE-2026-110723/README.md) | [eclipse-csp-forwarded-for-pause](eclipse-csp-forwarded-for-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110728](../cve/CVE-2026-110728/README.md) | [aiktp-sync-resources-pause](aiktp-sync-resources-pause/) | 29 | 13 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-110732](../cve/CVE-2026-110732/README.md) | [ai-engine-mcp-registration-pause](ai-engine-mcp-registration-pause/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-111106](../cve/CVE-2026-111106/README.md) | [mail-mint-segment-contacts-pause](mail-mint-segment-contacts-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-111214](../cve/CVE-2026-111214/README.md) | [pfsense-qinq-interface-name-guard](pfsense-qinq-interface-name-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-111334](../cve/CVE-2026-111334/README.md) | [netscaler-endpoint-analysis-request-guard](netscaler-endpoint-analysis-request-guard/) | 7 | 2 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-111443](../cve/CVE-2026-111443/README.md) | [wheels-request-test-context-pause](wheels-request-test-context-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-111446](../cve/CVE-2026-111446/README.md) | [wheels-public-dev-tools-pause](wheels-public-dev-tools-pause/) | 12 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-111497](../cve/CVE-2026-111497/README.md) | [bundled-brotli-stream-guard](bundled-brotli-stream-guard/) · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals) | 16 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-111560](../cve/CVE-2026-111560/README.md) | **Do not deploy.** [barracuda-timezone-setting-os-command-injection-guard](barracuda-timezone-setting-os-command-injection-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2026-111793](../cve/CVE-2026-111793/README.md) | [openwave-webtop-transcoder-file-type-bypass-guard](openwave-webtop-transcoder-file-type-bypass-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-111888](../cve/CVE-2026-111888/README.md) | [phpmyfaq-news-update-pause](phpmyfaq-news-update-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-111907](../cve/CVE-2026-111907/README.md) | [phpmyfaq-database-update-pause](phpmyfaq-database-update-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-111909](../cve/CVE-2026-111909/README.md) | [phpmyfaq-user-api-deletion-pause](phpmyfaq-user-api-deletion-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-111913](../cve/CVE-2026-111913/README.md) | [admidio-role-list-output-pause](admidio-role-list-output-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-111914](../cve/CVE-2026-111914/README.md) | [admidio-inventory-data-pause](admidio-inventory-data-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-111916](../cve/CVE-2026-111916/README.md) | [admidio-weblinks-feed-pause](admidio-weblinks-feed-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-112189](../cve/CVE-2026-112189/README.md) | [medusa-product-import-pause](medusa-product-import-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-112347](../cve/CVE-2026-112347/README.md) | [kirki-page-update-pause](kirki-page-update-pause/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-112779](../cve/CVE-2026-112779/README.md) | [grav-language-translation-pause](grav-language-translation-pause/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114066](../cve/CVE-2026-114066/README.md) | [trigger-dev-batch-submission-pause](trigger-dev-batch-submission-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114069](../cve/CVE-2026-114069/README.md) | [trigger-dev-environment-read-pause](trigger-dev-environment-read-pause/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114072](../cve/CVE-2026-114072/README.md) | [trigger-dev-slack-callback-pause](trigger-dev-slack-callback-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114084](../cve/CVE-2026-114084/README.md) | [trigger-dev-realtime-runs-pause](trigger-dev-realtime-runs-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114089](../cve/CVE-2026-114089/README.md) | [trigger-dev-cli-authorization-pause](trigger-dev-cli-authorization-pause/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114093](../cve/CVE-2026-114093/README.md) | [trigger-dev-logout-read-pause](trigger-dev-logout-read-pause/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114136](../cve/CVE-2026-114136/README.md) | [django-rest-charset-guard](django-rest-charset-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-114278](../cve/CVE-2026-114278/README.md) | [che-exec-configuration-pause](che-exec-configuration-pause/) | 16 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114359](../cve/CVE-2026-114359/README.md) | [kura-deployment-upload](kura-deployment-upload/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-11446](../cve/CVE-2026-11446/README.md) | [booktics-order-api-pause](booktics-order-api-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114476](../cve/CVE-2026-114476/README.md) | [hmailserver-role-removal-pause](hmailserver-role-removal-pause/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114477](../cve/CVE-2026-114477/README.md) | [hmailserver-metrics-history-pause](hmailserver-metrics-history-pause/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114509](../cve/CVE-2026-114509/README.md) | [laravel-tokenguard-credential-type-guard](laravel-tokenguard-credential-type-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-11454](../cve/CVE-2026-11454/README.md) | [groundhogg-contact-item-reads](groundhogg-contact-item-reads/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114604](../cve/CVE-2026-114604/README.md) | [graphql-tools-incremental-result-merge-guard](graphql-tools-incremental-result-merge-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-114605](../cve/CVE-2026-114605/README.md) | [dnspython-compression-pointer-chain-guard](dnspython-compression-pointer-chain-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-114625](../cve/CVE-2026-114625/README.md) | [velocloud-orchestrator-operator-escalation-guard](velocloud-orchestrator-operator-escalation-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114659](../cve/CVE-2026-114659/README.md) | [grav-flex-pages-api-pause](grav-flex-pages-api-pause/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-114938](../cve/CVE-2026-114938/README.md) | [java4shell-base64-tail-guard](java4shell-base64-tail-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-115560](../cve/CVE-2026-115560/README.md) | [php2shell-session-upload-progress-guard](php2shell-session-upload-progress-guard/) · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals) | 4 | 1 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116069](../cve/CVE-2026-116069/README.md) | [niubigeo-audit-plan](niubigeo-audit-plan/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116070](../cve/CVE-2026-116070/README.md) | [docker-proxy-configuration](docker-proxy-configuration/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116167](../cve/CVE-2026-116167/README.md) | [siyuan-auth-query](siyuan-auth-query/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116183](../cve/CVE-2026-116183/README.md) | [phpmyfaq-faq-create](phpmyfaq-faq-create/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116206](../cve/CVE-2026-116206/README.md) | [yeswiki-comment-writes](yeswiki-comment-writes/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116217](../cve/CVE-2026-116217/README.md) | [rosariosis-menu-report](rosariosis-menu-report/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116219](../cve/CVE-2026-116219/README.md) | [dolibarr-tools-export](dolibarr-tools-export/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116241](../cve/CVE-2026-116241/README.md) | [pgadmin-query-export-command-guard](pgadmin-query-export-command-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-116468](../cve/CVE-2026-116468/README.md) | [wildfly-deployment-handler-rbac-bypass-guard](wildfly-deployment-handler-rbac-bypass-guard/) | 3 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2026-116552](../cve/CVE-2026-116552/README.md) | [likebtn-client-ip-pause](likebtn-client-ip-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116606](../cve/CVE-2026-116606/README.md) | [Source](../cve/CVE-2026-116606/http-request-filter/src/lib.rs) · Withdrawn after a bypass. Do not deploy. A replacement needs independent review. | 0 | 0 | unavailable | unavailable | unmeasured | unmeasured | compile only | pending |
| [CVE-2026-116817](../cve/CVE-2026-116817/README.md) | [openpanel-worker-board](openpanel-worker-board/) | 8 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116818](../cve/CVE-2026-116818/README.md) | [openpanel-visitor-stream](openpanel-visitor-stream/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116825](../cve/CVE-2026-116825/README.md) | [yeswiki-form-inbox](yeswiki-form-inbox/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-116826](../cve/CVE-2026-116826/README.md) | [yeswiki-page-duplication](yeswiki-page-duplication/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-117566](../cve/CVE-2026-117566/README.md) | [easyimages-file-views](easyimages-file-views/) | 20 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-118267](../cve/CVE-2026-118267/README.md) | [wpda-app-writes](wpda-app-writes/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-118527](../cve/CVE-2026-118527/README.md) | [ivanti-connect-secure-predictable-upload-guard](ivanti-connect-secure-predictable-upload-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-118691](../cve/CVE-2026-118691/README.md) | [xianyu-message-send-pause](xianyu-message-send-pause/) | 12 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-118754](../cve/CVE-2026-118754/README.md) | [dolibarr-public-recruitment-view-pause](dolibarr-public-recruitment-view-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-118804](../cve/CVE-2026-118804/README.md) | [bricks-query-result-pause](bricks-query-result-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119049](../cve/CVE-2026-119049/README.md) | [freemail-mailbox-creation-pause](freemail-mailbox-creation-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119171](../cve/CVE-2026-119171/README.md) | **Do not deploy.** [woocommerce-paid-option-surcharge-bypass-guard](woocommerce-paid-option-surcharge-bypass-guard/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119302](../cve/CVE-2026-119302/README.md) | [notificationx-unauth-shortcode-execution-guard](notificationx-unauth-shortcode-execution-guard/) | 7 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119325](../cve/CVE-2026-119325/README.md) | [bricks-popup-content-pause](bricks-popup-content-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119545](../cve/CVE-2026-119545/README.md) | [forgejo-openid-discovery-pause](forgejo-openid-discovery-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119547](../cve/CVE-2026-119547/README.md) | [forgejo-public-key-detail-pause](forgejo-public-key-detail-pause/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119565](../cve/CVE-2026-119565/README.md) | [plausible-traffic-rule-update-pause](plausible-traffic-rule-update-pause/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119596](../cve/CVE-2026-119596/README.md) | [unit3d-playlist-archive-pause](unit3d-playlist-archive-pause/) | 12 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119598](../cve/CVE-2026-119598/README.md) | [miaomiaowu-provider-config-pause](miaomiaowu-provider-config-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119611](../cve/CVE-2026-119611/README.md) | [nextgen-gallery-tags](nextgen-gallery-tags/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119618](../cve/CVE-2026-119618/README.md) | [apache-http-server-http-2-header-guard](apache-http-server-http-2-header-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | blocked |
| [CVE-2026-119630](../cve/CVE-2026-119630/README.md) | [timetics-booking-post-guard](timetics-booking-post-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119648](../cve/CVE-2026-119648/README.md) | [blueking-association-search-pause](blueking-association-search-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119650](../cve/CVE-2026-119650/README.md) | [hula-privacy-management-pause](hula-privacy-management-pause/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119651](../cve/CVE-2026-119651/README.md) | [hula-moment-deletion-pause](hula-moment-deletion-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119652](../cve/CVE-2026-119652/README.md) | [hula-friend-list-pause](hula-friend-list-pause/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119705](../cve/CVE-2026-119705/README.md) | [serpbear-notification-pause](serpbear-notification-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119709](../cve/CVE-2026-119709/README.md) | [grimoire-metadata-fetch-pause](grimoire-metadata-fetch-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119711](../cve/CVE-2026-119711/README.md) | [pipeshub-forwarded-for-pause](pipeshub-forwarded-for-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119751](../cve/CVE-2026-119751/README.md) | [content-egg-render-block-post-pause](content-egg-render-block-post-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-119977](../cve/CVE-2026-119977/README.md) | [wordpress-upgrade-staging-path-guard](wordpress-upgrade-staging-path-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-120209](../cve/CVE-2026-120209/README.md) | [aj-report-share-token-rce-guard](aj-report-share-token-rce-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-120428](../cve/CVE-2026-120428/README.md) | [pandawiki-shared-files-pause](pandawiki-shared-files-pause/) | 20 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-120447](../cve/CVE-2026-120447/README.md) | [hotgo-mobile-access-pause](hotgo-mobile-access-pause/) | 19 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-120448](../cve/CVE-2026-120448/README.md) | [doracms-key-change-pause](doracms-key-change-pause/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-120522](../cve/CVE-2026-120522/README.md) | [fluent-forms-cloud-storage-path-guard](fluent-forms-cloud-storage-path-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-120526](../cve/CVE-2026-120526/README.md) | [wcfm-vendor-registration-pause](wcfm-vendor-registration-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-120550](../cve/CVE-2026-120550/README.md) | [wpum-self-profile-rest-post-pause](wpum-self-profile-rest-post-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-12062](../cve/CVE-2026-12062/README.md) | [adaudit-plus-sql-injection-guard](adaudit-plus-sql-injection-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-120741](../cve/CVE-2026-120741/README.md) | [motopress-lite-customer-creation-pause](motopress-lite-customer-creation-pause/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-120753](../cve/CVE-2026-120753/README.md) | [ditto-reserved-subject-query](ditto-reserved-subject-query/) | 14 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-120869](../cve/CVE-2026-120869/README.md) | [netscaler-console-authentication-bypass-guard](netscaler-console-authentication-bypass-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-12124](../cve/CVE-2026-12124/README.md) | [pdfdraft-embedded-pdf](pdfdraft-embedded-pdf/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-121427](../cve/CVE-2026-121427/README.md) | [azuracast-profile-edit-pause](azuracast-profile-edit-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-121430](../cve/CVE-2026-121430/README.md) | [azuracast-waveform-pause](azuracast-waveform-pause/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-121433](../cve/CVE-2026-121433/README.md) | [azuracast-bulk-files-pause](azuracast-bulk-files-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-121448](../cve/CVE-2026-121448/README.md) | [dockhand-stack-pause](dockhand-stack-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-121451](../cve/CVE-2026-121451/README.md) | [ab-download-headless-pause](ab-download-headless-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-121562](../cve/CVE-2026-121562/README.md) | [ctfd-team-directory-pause](ctfd-team-directory-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-121653](../cve/CVE-2026-121653/README.md) | [ivanti-epm-core-api-sql-guard](ivanti-epm-core-api-sql-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-121683](../cve/CVE-2026-121683/README.md) | [ivanti-csa-missing-authentication-guard](ivanti-csa-missing-authentication-guard/) | 3 | 1 | passed | pending | both decisions | passed | listener | pending |
| [CVE-2026-121719](../cve/CVE-2026-121719/README.md) | [shibboleth-eppn-field-guard](shibboleth-eppn-field-guard/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-121728](../cve/CVE-2026-121728/README.md) | [sourcehut-registration-step-pause](sourcehut-registration-step-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-122991](../cve/CVE-2026-122991/README.md) | [ironic-external-lookup](ironic-external-lookup/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-123218](../cve/CVE-2026-123218/README.md) | [ibm-aspera-faspex-message-authorization-guard](ibm-aspera-faspex-message-authorization-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-123488](../cve/CVE-2026-123488/README.md) | [craft-cms-search-sql-injection-guard](craft-cms-search-sql-injection-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-123628](../cve/CVE-2026-123628/README.md) | [webmethods-integration-server-environment-guard](webmethods-integration-server-environment-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-123659](../cve/CVE-2026-123659/README.md) | [profilepress-member-directory-role-bypass-guard](profilepress-member-directory-role-bypass-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-123668](../cve/CVE-2026-123668/README.md) | **Do not deploy.** [getpaid-payment-bypass-via-fractional-quantity-guard](getpaid-payment-bypass-via-fractional-quantity-guard/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-123769](../cve/CVE-2026-123769/README.md) | [suredash-rest-settings-pause](suredash-rest-settings-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-123807](../cve/CVE-2026-123807/README.md) | [signal-k-resources-api-traversal-guard](signal-k-resources-api-traversal-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-12400](../cve/CVE-2026-12400/README.md) | [flowforms-individual-form](flowforms-individual-form/) | 13 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124020](../cve/CVE-2026-124020/README.md) | [cwp-password-reset-host-header-guard](cwp-password-reset-host-header-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-124021](../cve/CVE-2026-124021/README.md) | [cwp-authorization-bypass-in-the-remote-api-guard](cwp-authorization-bypass-in-the-remote-api-guard/) | 10 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-12408](../cve/CVE-2026-12408/README.md) | [slim-seo-ai-meta](slim-seo-ai-meta/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-12428](../cve/CVE-2026-12428/README.md) | [acf-field-block-values](acf-field-block-values/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-12433](../cve/CVE-2026-12433/README.md) | [hydra-booking-reservation-details](hydra-booking-reservation-details/) | 13 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124424](../cve/CVE-2026-124424/README.md) | [avideo-ai-async-receiver](avideo-ai-async-receiver/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124433](../cve/CVE-2026-124433/README.md) | [phpmyfaq-group-deletion](phpmyfaq-group-deletion/) | 14 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124452](../cve/CVE-2026-124452/README.md) | [openemr-eye-exam-report](openemr-eye-exam-report/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124457](../cve/CVE-2026-124457/README.md) | [openemr-billing-eob-process](openemr-billing-eob-process/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124458](../cve/CVE-2026-124458/README.md) | [openemr-fhir-person-read](openemr-fhir-person-read/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124468](../cve/CVE-2026-124468/README.md) | [openemr-insurance-employer-search](openemr-insurance-employer-search/) | 19 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124471](../cve/CVE-2026-124471/README.md) | [openemr-billing-invoice](openemr-billing-invoice/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124472](../cve/CVE-2026-124472/README.md) | [openemr-billing-note-post](openemr-billing-note-post/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124473](../cve/CVE-2026-124473/README.md) | [openemr-soap-note-update](openemr-soap-note-update/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124476](../cve/CVE-2026-124476/README.md) | [openemr-portal-payment-library](openemr-portal-payment-library/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124480](../cve/CVE-2026-124480/README.md) | [openemr-questionnaire-list](openemr-questionnaire-list/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124487](../cve/CVE-2026-124487/README.md) | [openemr-document-reference-operation](openemr-document-reference-operation/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-124489](../cve/CVE-2026-124489/README.md) | [openemr-portal-payment-page](openemr-portal-payment-page/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-125010](../cve/CVE-2026-125010/README.md) | [multiparcels-sender-setting](multiparcels-sender-setting/) | 13 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-125117](../cve/CVE-2026-125117/README.md) | [mongoose-data-merge-prototype-pollution-guard](mongoose-data-merge-prototype-pollution-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-125363](../cve/CVE-2026-125363/README.md) | [mikrodash-channel-test](mikrodash-channel-test/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-125380](../cve/CVE-2026-125380/README.md) | [dataroom-dataset-test](dataroom-dataset-test/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-125381](../cve/CVE-2026-125381/README.md) | [dataroom-dataset-run](dataroom-dataset-run/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-125398](../cve/CVE-2026-125398/README.md) | [instatic-row-author](instatic-row-author/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-12569](../cve/CVE-2026-12569/README.md) | [windchill-deserialization-guard](windchill-deserialization-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-125838](../cve/CVE-2026-125838/README.md) | [webriti-quality-theme-csrf-on-theme-options-guard](webriti-quality-theme-csrf-on-theme-options-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-125839](../cve/CVE-2026-125839/README.md) | [webriti-elitepress-theme-csrf-on-theme-options-guard](webriti-elitepress-theme-csrf-on-theme-options-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-125840](../cve/CVE-2026-125840/README.md) | [webriti-rambo-theme-csrf-on-theme-options-guard](webriti-rambo-theme-csrf-on-theme-options-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-125841](../cve/CVE-2026-125841/README.md) | [webriti-heroic-theme-csrf-on-theme-options-guard](webriti-heroic-theme-csrf-on-theme-options-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-125842](../cve/CVE-2026-125842/README.md) | [webriti-wallstreet-agency-settings-guard](webriti-wallstreet-agency-settings-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-125843](../cve/CVE-2026-125843/README.md) | [spasalon-theme-csrf-on-theme-options-guard](spasalon-theme-csrf-on-theme-options-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-126082](../cve/CVE-2026-126082/README.md) | [rails-active-storage-imagemagick-coder-guard](rails-active-storage-imagemagick-coder-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | blocked |
| [CVE-2026-12609](../cve/CVE-2026-12609/README.md) | [theia-hosted-plugin-files](theia-hosted-plugin-files/) | 13 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126147](../cve/CVE-2026-126147/README.md) | [fortimail-path-traversal-to-code-execution-guard](fortimail-path-traversal-to-code-execution-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-126150](../cve/CVE-2026-126150/README.md) | [fortimail-ibe-password-recovery-guard](fortimail-ibe-password-recovery-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-126155](../cve/CVE-2026-126155/README.md) | [fortimail-ibe-session-authorization-guard](fortimail-ibe-session-authorization-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126156](../cve/CVE-2026-126156/README.md) | [fortimail-ibe-account-key-guard](fortimail-ibe-account-key-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126157](../cve/CVE-2026-126157/README.md) | [fortimail-secure-email-account-access-guard](fortimail-secure-email-account-access-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126164](../cve/CVE-2026-126164/README.md) | [fortimail-web-request-sql-guard](fortimail-web-request-sql-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-126170](../cve/CVE-2026-126170/README.md) | [fortimanager-and-fortianalyzer-output-encoding-guard](fortimanager-and-fortianalyzer-output-encoding-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126187](../cve/CVE-2026-126187/README.md) | [react-server-component-payload-guard](react-server-component-payload-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-126229](../cve/CVE-2026-126229/README.md) | [fortianalyzer-and-fortimanager-vdom-access-guard](fortianalyzer-and-fortimanager-vdom-access-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126251](../cve/CVE-2026-126251/README.md) | [fortiauthenticator-authorization-route-guard](fortiauthenticator-authorization-route-guard/) · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-126257](../cve/CVE-2026-126257/README.md) | [fortiauthenticator-hardcoded-password-guard](fortiauthenticator-hardcoded-password-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-126263](../cve/CVE-2026-126263/README.md) | [fortimail-authenticated-request-sql-guard](fortimail-authenticated-request-sql-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-126321](../cve/CVE-2026-126321/README.md) | [dockhand-file-content-pause](dockhand-file-content-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126400](../cve/CVE-2026-126400/README.md) | [password-pusher-forwarding-reservation](password-pusher-forwarding-reservation/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126422](../cve/CVE-2026-126422/README.md) | [openemr-list-touch-pause](openemr-list-touch-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126437](../cve/CVE-2026-126437/README.md) | [openemr-portal-template-download-pause](openemr-portal-template-download-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126461](../cve/CVE-2026-126461/README.md) | [openemr-ajax-settings-pause](openemr-ajax-settings-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126483](../cve/CVE-2026-126483/README.md) | [openemr-ippf-report-pause](openemr-ippf-report-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126486](../cve/CVE-2026-126486/README.md) | [openemr-portal-template-import-pause](openemr-portal-template-import-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126613](../cve/CVE-2026-126613/README.md) | [hmailserver-rest-unbounded-json-allocation-guard](hmailserver-rest-unbounded-json-allocation-guard/) | 7 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126623](../cve/CVE-2026-126623/README.md) | [hmailserver-json-reader-complexity-dos-guard](hmailserver-json-reader-complexity-dos-guard/) | 12 | 4 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126714](../cve/CVE-2026-126714/README.md) | [phpaftershell-session-upload-progress-guard](phpaftershell-session-upload-progress-guard/) · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals) | 4 | 1 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126937](../cve/CVE-2026-126937/README.md) | [zipline-completed-setup-pause](zipline-completed-setup-pause/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126941](../cve/CVE-2026-126941/README.md) | [zipline-user-data-reads-pause](zipline-user-data-reads-pause/) | 22 | 11 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126946](../cve/CVE-2026-126946/README.md) | [zipline-profile-edits-pause](zipline-profile-edits-pause/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126947](../cve/CVE-2026-126947/README.md) | [zipline-short-url-creation-pause](zipline-short-url-creation-pause/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126949](../cve/CVE-2026-126949/README.md) | [zipline-file-rename-pause](zipline-file-rename-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126950](../cve/CVE-2026-126950/README.md) | [zipline-custom-extension-pause](zipline-custom-extension-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-126951](../cve/CVE-2026-126951/README.md) | [zipline-raw-file-reads-pause](zipline-raw-file-reads-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127076](../cve/CVE-2026-127076/README.md) | [buildpiper-git-repository-list-pause](buildpiper-git-repository-list-pause/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127077](../cve/CVE-2026-127077/README.md) | [buildpiper-environment-creation-pause](buildpiper-environment-creation-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127081](../cve/CVE-2026-127081/README.md) | [buildpiper-pipeline-stage-pause](buildpiper-pipeline-stage-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127102](../cve/CVE-2026-127102/README.md) | [basyx-submodel-element-list-pause](basyx-submodel-element-list-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127136](../cve/CVE-2026-127136/README.md) | [nelio-post-items](nelio-post-items/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127171](../cve/CVE-2026-127171/README.md) | [nelio-reference-search](nelio-reference-search/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127211](../cve/CVE-2026-127211/README.md) | [multivendorx-store-guard](multivendorx-store-guard/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127213](../cve/CVE-2026-127213/README.md) | [learnpress-wishlist-change-via-idor-guard](learnpress-wishlist-change-via-idor-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127214](../cve/CVE-2026-127214/README.md) | [flowise-custom-function-module-subpath-guard](flowise-custom-function-module-subpath-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-127215](../cve/CVE-2026-127215/README.md) | [kanbanz-admin-ajax-access-guard](kanbanz-admin-ajax-access-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127216](../cve/CVE-2026-127216/README.md) | [injection-guard-settings-request-guard](injection-guard-settings-request-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127217](../cve/CVE-2026-127217/README.md) | [post-to-google-my-business-fetch-url-guard](post-to-google-my-business-fetch-url-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127219](../cve/CVE-2026-127219/README.md) | [wpchat-claim-offer](wpchat-claim-offer/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127223](../cve/CVE-2026-127223/README.md) | [gfi-helpdesk-staff-group-insert-guard](gfi-helpdesk-staff-group-insert-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-127224](../cve/CVE-2026-127224/README.md) | [gfi-helpdesk-archive-export-guard](gfi-helpdesk-archive-export-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-1273](../cve/CVE-2026-1273/README.md) | [postx-starter-content](postx-starter-content/) | 25 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-12736](../cve/CVE-2026-12736/README.md) | [wpify-woo-option-change-pause](wpify-woo-option-change-pause/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-12800](../cve/CVE-2026-12800/README.md) | [premium-packages-cart-coupon](premium-packages-cart-coupon/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-128014](../cve/CVE-2026-128014/README.md) | [frankenphp-brotli-decoder-out-of-bounds-write-guard](frankenphp-brotli-decoder-out-of-bounds-write-guard/) · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals) | 16 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-128023](../cve/CVE-2026-128023/README.md) | [frankenphp-dot-header-trust-spoof-in-php-guard](frankenphp-dot-header-trust-spoof-in-php-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-128027](../cve/CVE-2026-128027/README.md) | [frankenphp-bundled-library-input-guard](frankenphp-bundled-library-input-guard/) | 2 | 0 | passed | pending | continuations only | passed | listener | blocked |
| [CVE-2026-128119](../cve/CVE-2026-128119/README.md) | [sveltekit-query-batch-argument-guard](sveltekit-query-batch-argument-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-128120](../cve/CVE-2026-128120/README.md) | [sveltekit-form-data-guard](sveltekit-form-data-guard/) | 5 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-128124](../cve/CVE-2026-128124/README.md) | [aiohttp-host-header-mask-guard](aiohttp-host-header-mask-guard/) · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals) | 4 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-128125](../cve/CVE-2026-128125/README.md) | [aiohttp-cookiejar-resource-exhaustion-guard](aiohttp-cookiejar-resource-exhaustion-guard/) | 5 | 1 | passed | pending | both decisions | passed | listener | blocked |
| [CVE-2026-128126](../cve/CVE-2026-128126/README.md) | [aiohttp-form-post-guard](aiohttp-form-post-guard/) · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals) | 14 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-128127](../cve/CVE-2026-128127/README.md) | [aiohttp-multipart-post-guard](aiohttp-multipart-post-guard/) · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals) | 10 | 2 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-128130](../cve/CVE-2026-128130/README.md) | [aiohttp-python-parser-buffer-guard](aiohttp-python-parser-buffer-guard/) · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals) | 11 | 2 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-128131](../cve/CVE-2026-128131/README.md) | [aiohttp-concatenated-stream-guard](aiohttp-concatenated-stream-guard/) · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals) | 21 | 14 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-129015](../cve/CVE-2026-129015/README.md) | [reviewx-storefront-svg-xxe-guard](reviewx-storefront-svg-xxe-guard/) | 4 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-1291](../cve/CVE-2026-1291/README.md) | [meow-gallery-shortcode-save](meow-gallery-shortcode-save/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-129161](../cve/CVE-2026-129161/README.md) | [free-fs-password-reset-code-guard](free-fs-password-reset-code-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-129165](../cve/CVE-2026-129165/README.md) | [tactical-rmm-report-preview-file-url-guard](tactical-rmm-report-preview-file-url-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-129167](../cve/CVE-2026-129167/README.md) | [seadoc-absolute-path-traversal-guard](seadoc-absolute-path-traversal-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-129171](../cve/CVE-2026-129171/README.md) | [nginxpulse-sql-injection-on-the-stats-route-guard](nginxpulse-sql-injection-on-the-stats-route-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-12918](../cve/CVE-2026-12918/README.md) | [mail-mint-campaign-recipients](mail-mint-campaign-recipients/) | 19 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-129180](../cve/CVE-2026-129180/README.md) | [visitor-management-system-action-page-sql-guard](visitor-management-system-action-page-sql-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-129250](../cve/CVE-2026-129250/README.md) | [edimax-br6478acv2-pptp-username-guard](edimax-br6478acv2-pptp-username-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-129258](../cve/CVE-2026-129258/README.md) | [tenda-ac18-firmware-upgrade-request-guard](tenda-ac18-firmware-upgrade-request-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-129259](../cve/CVE-2026-129259/README.md) | [vanblog-stored-xss-via-the-image-upload-endpoint-guard](vanblog-stored-xss-via-the-image-upload-endpoint-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-129260](../cve/CVE-2026-129260/README.md) | [vanblog-custom-page-path-guard](vanblog-custom-page-path-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-129428](../cve/CVE-2026-129428/README.md) | [pulse-ai-approval-request-guard](pulse-ai-approval-request-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-129433](../cve/CVE-2026-129433/README.md) | [dokploy-backup-service-name-guard](dokploy-backup-service-name-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-12956](../cve/CVE-2026-12956/README.md) | [eventin-order-collection](eventin-order-collection/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-129700](../cve/CVE-2026-129700/README.md) | [ditto-thing-condition-pause](ditto-thing-condition-pause/) | 18 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-129916](../cve/CVE-2026-129916/README.md) | [ditto-policy-view-option-pause](ditto-policy-view-option-pause/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-130055](../cve/CVE-2026-130055/README.md) | [vidshop-product-api](vidshop-product-api/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-130159](../cve/CVE-2026-130159/README.md) | [repomanager-logfile-path-traversal-guard](repomanager-logfile-path-traversal-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-130160](../cve/CVE-2026-130160/README.md) | [repomanager-gpg-delete-injection-guard](repomanager-gpg-delete-injection-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-130683](../cve/CVE-2026-130683/README.md) | [siyuan-file-copy-guard](siyuan-file-copy-guard/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-130737](../cve/CVE-2026-130737/README.md) | [grav-account-patch-guard](grav-account-patch-guard/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-130742](../cve/CVE-2026-130742/README.md) | [grav-account-list-guard](grav-account-list-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-130791](../cve/CVE-2026-130791/README.md) | [dockhand-relocation-guard](dockhand-relocation-guard/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-130807](../cve/CVE-2026-130807/README.md) | **Do not deploy.** [Source](../cve/CVE-2026-130807/http-request-filter/src/lib.rs) · Use the HTTP/3 producer and semantic tests. Every request is refused. TLS shutdown needs a transport fix. | 0 | 0 | unavailable | unavailable | unmeasured | unmeasured | compile only | blocked |
| [CVE-2026-131579](../cve/CVE-2026-131579/README.md) | [hippoo-rest-extension-guard](hippoo-rest-extension-guard/) | 15 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-131581](../cve/CVE-2026-131581/README.md) | [pdf-poster-rest-ajax](pdf-poster-rest-ajax/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-131589](../cve/CVE-2026-131589/README.md) | [ai-engine-create-image-guard](ai-engine-create-image-guard/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-1320](../cve/CVE-2026-1320/README.md) | [secure-copy-forwarded-address](secure-copy-forwarded-address/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-1325](../cve/CVE-2026-1325/README.md) | [sangfor-login-password-edit](sangfor-login-password-edit/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-13323](../cve/CVE-2026-13323/README.md) | [openvsx-unpkg-content](openvsx-unpkg-content/) | 12 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-133408](../cve/CVE-2026-133408/README.md) | [wp-erp-crm-contact-creation-pause](wp-erp-crm-contact-creation-pause/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-133476](../cve/CVE-2026-133476/README.md) | [dolibarr-usf-sql-filters-guard](dolibarr-usf-sql-filters-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-133521](../cve/CVE-2026-133521/README.md) | [bar-assistant-membership](bar-assistant-membership/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-133542](../cve/CVE-2026-133542/README.md) | [komodo-login-return-pause](komodo-login-return-pause/) | 14 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-133924](../cve/CVE-2026-133924/README.md) | [woo-verification-resend-field](woo-verification-resend-field/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-133940](../cve/CVE-2026-133940/README.md) | [jtl-export-backup-pause](jtl-export-backup-pause/) | 10 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-133941](../cve/CVE-2026-133941/README.md) | [jtl-country-manager-pause](jtl-country-manager-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-134060](../cve/CVE-2026-134060/README.md) | [mailerpress-list-subscribe-pause](mailerpress-list-subscribe-pause/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-134249](../cve/CVE-2026-134249/README.md) | [siyuan-history-read-pause](siyuan-history-read-pause/) | 11 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-13425](../cve/CVE-2026-13425/README.md) | [cf7-database-feedback](cf7-database-feedback/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-134256](../cve/CVE-2026-134256/README.md) | [admidio-editor-upload-pause](admidio-editor-upload-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-134260](../cve/CVE-2026-134260/README.md) | [admidio-profile-edit-pause](admidio-profile-edit-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-134261](../cve/CVE-2026-134261/README.md) | [admidio-saved-lists-pause](admidio-saved-lists-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-134355](../cve/CVE-2026-134355/README.md) | [azuracast-station-profile-pause](azuracast-station-profile-pause/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-134448](../cve/CVE-2026-134448/README.md) | [dockhand-stack-editor-pause](dockhand-stack-editor-pause/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-134451](../cve/CVE-2026-134451/README.md) | [dockhand-provider-update-pause](dockhand-provider-update-pause/) | 13 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-13468](../cve/CVE-2026-13468/README.md) | [visualizer-chart-actions](visualizer-chart-actions/) | 13 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-135150](../cve/CVE-2026-135150/README.md) | [ditto-reserve-preauth-header](ditto-reserve-preauth-header/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-135623](../cve/CVE-2026-135623/README.md) | [gamipress-post-list-pause](gamipress-post-list-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-135643](../cve/CVE-2026-135643/README.md) | [video-gallery-client-address-reservation](video-gallery-client-address-reservation/) | 18 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-136280](../cve/CVE-2026-136280/README.md) | **Do not deploy.** [Source](../cve/CVE-2026-136280/http-request-filter/src/lib.rs) · Use the HTTP/3 producer and semantic tests. Every request is refused. Connection cleanup requires lifecycle state. | 0 | 0 | unavailable | unavailable | unmeasured | unmeasured | compile only | blocked |
| [CVE-2026-136522](../cve/CVE-2026-136522/README.md) | [cubewp-custom-form-submit-pause](cubewp-custom-form-submit-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-136889](../cve/CVE-2026-136889/README.md) | [wp-data-access-app-insert](wp-data-access-app-insert/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-137515](../cve/CVE-2026-137515/README.md) | [azuracast-relay-update-guard](azuracast-relay-update-guard/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-137556](../cve/CVE-2026-137556/README.md) | [dockhand-stack-compose-guard](dockhand-stack-compose-guard/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-13756](../cve/CVE-2026-13756/README.md) | [wp-grid-builder-metadata-pause](wp-grid-builder-metadata-pause/) | 21 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-137827](../cve/CVE-2026-137827/README.md) | **Do not deploy.** [Source](../cve/CVE-2026-137827/http-request-filter/src/lib.rs) · Use the HTTP/3 producer and semantic tests. Authority bounds cannot establish concurrency safety in the HTTP/2 host lookup. | 0 | 0 | unavailable | unavailable | unmeasured | unmeasured | compile only | blocked |
| [CVE-2026-137884](../cve/CVE-2026-137884/README.md) | **Do not deploy.** [Source](../cve/CVE-2026-137884/http-request-filter/src/lib.rs) · Use the HTTP/3 producer and semantic tests. Every request is refused. Mapping lifetime requires server state. | 0 | 0 | unavailable | unavailable | unmeasured | unmeasured | compile only | blocked |
| [CVE-2026-137956](../cve/CVE-2026-137956/README.md) | [avideo-wallet-configuration-pause](avideo-wallet-configuration-pause/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-138046](../cve/CVE-2026-138046/README.md) | [tomcat-webdav-write-slash-guard](tomcat-webdav-write-slash-guard/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-138152](../cve/CVE-2026-138152/README.md) | [otter-form-editor-pause](otter-form-editor-pause/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-138408](../cve/CVE-2026-138408/README.md) | [forgejo-email-change-pause](forgejo-email-change-pause/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-138782](../cve/CVE-2026-138782/README.md) | **Do not deploy.** [Source](../cve/CVE-2026-138782/http-request-filter/src/lib.rs) · Use the HTTP/3 producer and semantic tests. A semantic method check cannot inspect the original HTTP/2 pseudo-headers. | 0 | 0 | unavailable | unavailable | unmeasured | unmeasured | compile only | blocked |
| [CVE-2026-138785](../cve/CVE-2026-138785/README.md) | **Do not deploy.** [Source](../cve/CVE-2026-138785/http-request-filter/src/lib.rs) · Use the HTTP/3 producer and semantic tests. Every request is refused. Worker pool safety requires server state. | 0 | 0 | unavailable | unavailable | unmeasured | unmeasured | compile only | blocked |
| [CVE-2026-140023](../cve/CVE-2026-140023/README.md) | [easy-subscribe-rest-guard](easy-subscribe-rest-guard/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-140384](../cve/CVE-2026-140384/README.md) | [phpmyfaq-user-edit-guard](phpmyfaq-user-edit-guard/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-140385](../cve/CVE-2026-140385/README.md) | [phpmyfaq-webauthn-preparation-guard](phpmyfaq-webauthn-preparation-guard/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-141332](../cve/CVE-2026-141332/README.md) | [vanilla-recipe-image-guard](vanilla-recipe-image-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-141361](../cve/CVE-2026-141361/README.md) | [couchdb-proxy-field-isolation-guard](couchdb-proxy-field-isolation-guard/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-14250](../cve/CVE-2026-14250/README.md) | [themehunk-rest-registration](themehunk-rest-registration/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-14262](../cve/CVE-2026-14262/README.md) | [simple-jwt-login-pair-pause](simple-jwt-login-pair-pause/) | 40 | 24 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-142748](../cve/CVE-2026-142748/README.md) | [nemesiis-breakout-path-guard](nemesiis-breakout-path-guard/) | 4 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-14281](../cve/CVE-2026-14281/README.md) | [wawp-public-signup](wawp-public-signup/) | 13 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-14328](../cve/CVE-2026-14328/README.md) | [eazy-plugin-manager-admin-login](eazy-plugin-manager-admin-login/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-1437](../cve/CVE-2026-1437/README.md) | [graylog-web-user-edits](graylog-web-user-edits/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-1438](../cve/CVE-2026-1438/README.md) | [graylog-web-node](graylog-web-node/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-1440](../cve/CVE-2026-1440/README.md) | [graylog-web-pipeline](graylog-web-pipeline/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-1441](../cve/CVE-2026-1441/README.md) | [graylog-web-index-set](graylog-web-index-set/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-144230](../cve/CVE-2026-144230/README.md) | [custom-contact-form-rest-guard](custom-contact-form-rest-guard/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-144440](../cve/CVE-2026-144440/README.md) | [medusa-regions-query-guard](medusa-regions-query-guard/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-144441](../cve/CVE-2026-144441/README.md) | [medusa-products-query-guard](medusa-products-query-guard/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-144463](../cve/CVE-2026-144463/README.md) | [graylog-user-permission-writes-pause](graylog-user-permission-writes-pause/) | 25 | 11 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-144467](../cve/CVE-2026-144467/README.md) | [dolibarr-user-bank-pause](dolibarr-user-bank-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-144489](../cve/CVE-2026-144489/README.md) | [teleport-connection-upgrade-guard](teleport-connection-upgrade-guard/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-144709](../cve/CVE-2026-144709/README.md) | [mistral-target-headers-guard](mistral-target-headers-guard/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145028](../cve/CVE-2026-145028/README.md) | [avideo-roku-feed-pause](avideo-roku-feed-pause/) | 14 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145043](../cve/CVE-2026-145043/README.md) | [stoatchat-member-edits-pause](stoatchat-member-edits-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145049](../cve/CVE-2026-145049/README.md) | [siyuan-ui-registration-pause](siyuan-ui-registration-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145063](../cve/CVE-2026-145063/README.md) | [trigger-dev-sso-pause](trigger-dev-sso-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145089](../cve/CVE-2026-145089/README.md) | [siyuan-heading-children-pause](siyuan-heading-children-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145093](../cve/CVE-2026-145093/README.md) | [siyuan-recent-blocks-pause](siyuan-recent-blocks-pause/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145581](../cve/CVE-2026-145581/README.md) | [dockhand-container-terminals](dockhand-container-terminals/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145594](../cve/CVE-2026-145594/README.md) | [avideo-comments-json](avideo-comments-json/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145615](../cve/CVE-2026-145615/README.md) | [snipe-it-client-forwarding-field](snipe-it-client-forwarding-field/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145616](../cve/CVE-2026-145616/README.md) | [snipe-it-assigned-accessories](snipe-it-assigned-accessories/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145617](../cve/CVE-2026-145617/README.md) | [snipe-it-bulk-user-checkin](snipe-it-bulk-user-checkin/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145619](../cve/CVE-2026-145619/README.md) | [snipe-it-saml-callback](snipe-it-saml-callback/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145626](../cve/CVE-2026-145626/README.md) | [snipe-it-bulk-user-edits](snipe-it-bulk-user-edits/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145635](../cve/CVE-2026-145635/README.md) | [snipe-it-maintenance-changes](snipe-it-maintenance-changes/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145639](../cve/CVE-2026-145639/README.md) | [snipe-it-license-history-reports](snipe-it-license-history-reports/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145640](../cve/CVE-2026-145640/README.md) | [snipe-it-hardware-creation](snipe-it-hardware-creation/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145641](../cve/CVE-2026-145641/README.md) | [snipe-it-license-seat-writes](snipe-it-license-seat-writes/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145644](../cve/CVE-2026-145644/README.md) | [snipe-it-user-reset](snipe-it-user-reset/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145645](../cve/CVE-2026-145645/README.md) | [snipe-it-user-license-list](snipe-it-user-license-list/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145661](../cve/CVE-2026-145661/README.md) | [artex-workspace-isolation](artex-workspace-isolation/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-145662](../cve/CVE-2026-145662/README.md) | [artex-model-list-submissions](artex-model-list-submissions/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-147197](../cve/CVE-2026-147197/README.md) | [couchdb-public-replication-request-guard](couchdb-public-replication-request-guard/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-147205](../cve/CVE-2026-147205/README.md) | [couchdb-uncompressed-request-guard](couchdb-uncompressed-request-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-147618](../cve/CVE-2026-147618/README.md) | [avideo-live-embed-view](avideo-live-embed-view/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-147648](../cve/CVE-2026-147648/README.md) | [snipe-report-template-reads](snipe-report-template-reads/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-147652](../cve/CVE-2026-147652/README.md) | [froxlor-installer-access](froxlor-installer-access/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-147724](../cve/CVE-2026-147724/README.md) | [bricksforge-public-form-upload-guard](bricksforge-public-form-upload-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-147758](../cve/CVE-2026-147758/README.md) | [fakerpress-media-generation-pause](fakerpress-media-generation-pause/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-147782](../cve/CVE-2026-147782/README.md) | [vertx-cleartext-upgrade-guard](vertx-cleartext-upgrade-guard/) | 6 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-147807](../cve/CVE-2026-147807/README.md) | [prospero-company-edit-guard](prospero-company-edit-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-147808](../cve/CVE-2026-147808/README.md) | [ragflow-search-list-guard](ragflow-search-list-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-147820](../cve/CVE-2026-147820/README.md) | [chibisafe-bulk-delete](chibisafe-bulk-delete/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-149121](../cve/CVE-2026-149121/README.md) | [gamipress-rest-posts](gamipress-rest-posts/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-149408](../cve/CVE-2026-149408/README.md) | [dockhand-general-post-guard](dockhand-general-post-guard/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-149409](../cve/CVE-2026-149409/README.md) | [dockhand-auth-settings-guard](dockhand-auth-settings-guard/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-149412](../cve/CVE-2026-149412/README.md) | [avideo-livelinks-proxy-guard](avideo-livelinks-proxy-guard/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-14946](../cve/CVE-2026-14946/README.md) | [frauscher-fds-upload-views-pause](frauscher-fds-upload-views-pause/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-149474](../cve/CVE-2026-149474/README.md) | [admidio-message-editor-guard](admidio-message-editor-guard/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-14949](../cve/CVE-2026-14949/README.md) | [frauscher-fds-account-create-pause](frauscher-fds-account-create-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-14952](../cve/CVE-2026-14952/README.md) | [frauscher-fds-downloads-pause](frauscher-fds-downloads-pause/) | 16 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-14953](../cve/CVE-2026-14953/README.md) | [frauscher-fds-user-list-pause](frauscher-fds-user-list-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-149587](../cve/CVE-2026-149587/README.md) | [pixelyoursite-profile-import-pause](pixelyoursite-profile-import-pause/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-150091](../cve/CVE-2026-150091/README.md) | [vertx-web-literal-path-guard](vertx-web-literal-path-guard/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-15022](../cve/CVE-2026-15022/README.md) | [tutor-quiz-attempt-details-pause](tutor-quiz-attempt-details-pause/) | 26 | 17 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-150449](../cve/CVE-2026-150449/README.md) | [location-weather-block-style-pause](location-weather-block-style-pause/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-150541](../cve/CVE-2026-150541/README.md) | [ats-range-ident-guard](ats-range-ident-guard/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-150549](../cve/CVE-2026-150549/README.md) | [ats-stale-intercept-guard](ats-stale-intercept-guard/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-150660](../cve/CVE-2026-150660/README.md) | [grav-page-sync-pause](grav-page-sync-pause/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-150661](../cve/CVE-2026-150661/README.md) | [grav-batch-page-write-pause](grav-batch-page-write-pause/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-15095](../cve/CVE-2026-15095/README.md) | [ctxfeed-config-save](ctxfeed-config-save/) | 13 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-151496](../cve/CVE-2026-151496/README.md) | [avideo-ffmpeg-controls-guard](avideo-ffmpeg-controls-guard/) | 13 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-151498](../cve/CVE-2026-151498/README.md) | [avideo-video-add-guard](avideo-video-add-guard/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-151523](../cve/CVE-2026-151523/README.md) | [azuracast-liquidsoap-log-guard](azuracast-liquidsoap-log-guard/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-151526](../cve/CVE-2026-151526/README.md) | [azuracast-key-creation-guard](azuracast-key-creation-guard/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-151529](../cve/CVE-2026-151529/README.md) | [azuracast-mount-intro-guard](azuracast-mount-intro-guard/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-15162](../cve/CVE-2026-15162/README.md) | [salesforce-object-sync-push-pause](salesforce-object-sync-push-pause/) | 21 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-15291](../cve/CVE-2026-15291/README.md) | [chat-help-lead-resources](chat-help-lead-resources/) | 21 | 14 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-15335](../cve/CVE-2026-15335/README.md) | [booking-package-request-pause](booking-package-request-pause/) | 21 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-154358](../cve/CVE-2026-154358/README.md) | [forgejo-create-release](forgejo-create-release/) | 13 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-154393](../cve/CVE-2026-154393/README.md) | [vince-vendor-views](vince-vendor-views/) | 17 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-155593](../cve/CVE-2026-155593/README.md) | [zitadel-attribute-query-guard](zitadel-attribute-query-guard/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-155594](../cve/CVE-2026-155594/README.md) | [zitadel-project-create-guard](zitadel-project-create-guard/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-1558](../cve/CVE-2026-1558/README.md) | [wp-recipe-maker-instacart](wp-recipe-maker-instacart/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-155806](../cve/CVE-2026-155806/README.md) | [instatic-bundle-export-guard](instatic-bundle-export-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-155817](../cve/CVE-2026-155817/README.md) | [komodo-webhook-listener-guard](komodo-webhook-listener-guard/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-155820](../cve/CVE-2026-155820/README.md) | [studerp-teacher-profile-guard](studerp-teacher-profile-guard/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-155825](../cve/CVE-2026-155825/README.md) | [glitchtip-legacy-comment-change-guard](glitchtip-legacy-comment-change-guard/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156041](../cve/CVE-2026-156041/README.md) | [avideo-playlist-embed-guard](avideo-playlist-embed-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156046](../cve/CVE-2026-156046/README.md) | [avideo-category-save-guard](avideo-category-save-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156049](../cve/CVE-2026-156049/README.md) | [avideo-live-lookup-guard](avideo-live-lookup-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156050](../cve/CVE-2026-156050/README.md) | [avideo-program-lookup-guard](avideo-program-lookup-guard/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156052](../cve/CVE-2026-156052/README.md) | [avideo-overlay-save-guard](avideo-overlay-save-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156053](../cve/CVE-2026-156053/README.md) | [avideo-playlist-manager-guard](avideo-playlist-manager-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156055](../cve/CVE-2026-156055/README.md) | [avideo-program-media-guard](avideo-program-media-guard/) | 13 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156056](../cve/CVE-2026-156056/README.md) | [avideo-restream-log-add-guard](avideo-restream-log-add-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156114](../cve/CVE-2026-156114/README.md) | [snipe-activity-report](snipe-activity-report/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156118](../cve/CVE-2026-156118/README.md) | [snipe-hardware-checkin](snipe-hardware-checkin/) | 13 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156119](../cve/CVE-2026-156119/README.md) | [snipe-location-selectlist](snipe-location-selectlist/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156122](../cve/CVE-2026-156122/README.md) | [snipe-requestable-list](snipe-requestable-list/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156126](../cve/CVE-2026-156126/README.md) | [snipe-checkout-requests](snipe-checkout-requests/) | 15 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156131](../cve/CVE-2026-156131/README.md) | [snipe-user-merge](snipe-user-merge/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156132](../cve/CVE-2026-156132/README.md) | [snipe-model-assets](snipe-model-assets/) | 13 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156137](../cve/CVE-2026-156137/README.md) | [snipe-transfer-view](snipe-transfer-view/) | 13 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156138](../cve/CVE-2026-156138/README.md) | [snipe-import-upload](snipe-import-upload/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156139](../cve/CVE-2026-156139/README.md) | [snipe-calendar-events](snipe-calendar-events/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156140](../cve/CVE-2026-156140/README.md) | [snipe-assigned-accessories](snipe-assigned-accessories/) | 13 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-156147](../cve/CVE-2026-156147/README.md) | [growi-page-create](growi-page-create/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-15704](../cve/CVE-2026-15704/README.md) | [basyx-shells-canonical-path](basyx-shells-canonical-path/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-15733](../cve/CVE-2026-15733/README.md) | [wgdashboard-os-command-injection-guard](wgdashboard-os-command-injection-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-15827](../cve/CVE-2026-15827/README.md) | [gutenkit-mailchimp-lists-pause](gutenkit-mailchimp-lists-pause/) | 16 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-1596](../cve/CVE-2026-1596/README.md) | [dlink-dwr-m961-quectel](dlink-dwr-m961-quectel/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-160556](../cve/CVE-2026-160556/README.md) | [omxremote-media-removal-guard](omxremote-media-removal-guard/) | 16 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-160567](../cve/CVE-2026-160567/README.md) | [opencoop-messaging-guard](opencoop-messaging-guard/) | 42 | 27 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-160657](../cve/CVE-2026-160657/README.md) | [papercut-rule-updates-guard](papercut-rule-updates-guard/) | 16 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-160675](../cve/CVE-2026-160675/README.md) | [magic-password-changes-guard](magic-password-changes-guard/) | 16 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-160840](../cve/CVE-2026-160840/README.md) | [fspbx-bulk-domain-removal-pause](fspbx-bulk-domain-removal-pause/) | 13 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-160873](../cve/CVE-2026-160873/README.md) | [pclink-pairing-approval-pause](pclink-pairing-approval-pause/) | 14 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-160967](../cve/CVE-2026-160967/README.md) | [testlink-database-installer-isolation](testlink-database-installer-isolation/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-161185](../cve/CVE-2026-161185/README.md) | [nginx-ui-manual-health-test-pause](nginx-ui-manual-health-test-pause/) | 16 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-161188](../cve/CVE-2026-161188/README.md) | [nginx-ui-debug-isolation](nginx-ui-debug-isolation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-161262](../cve/CVE-2026-161262/README.md) | [arangodb-aardvark-ui-pause](arangodb-aardvark-ui-pause/) | 17 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-161268](../cve/CVE-2026-161268/README.md) | [arangodb-foxx-management-pause](arangodb-foxx-management-pause/) | 17 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-161281](../cve/CVE-2026-161281/README.md) | [arangodb-task-registration-pause](arangodb-task-registration-pause/) | 16 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-161355](../cve/CVE-2026-161355/README.md) | [tunarr-media-source-edits-pause](tunarr-media-source-edits-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-161356](../cve/CVE-2026-161356/README.md) | [timetracker-form-login-pause](timetracker-form-login-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-161360](../cve/CVE-2026-161360/README.md) | [twofauth-refresh-pause](twofauth-refresh-pause/) | 13 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-161571](../cve/CVE-2026-161571/README.md) | [mmdl-password-recovery-pause](mmdl-password-recovery-pause/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162051](../cve/CVE-2026-162051/README.md) | [nocobase-ai-task-write-pause](nocobase-ai-task-write-pause/) | 21 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162058](../cve/CVE-2026-162058/README.md) | [nebulynk-direct-login-pause](nebulynk-direct-login-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162065](../cve/CVE-2026-162065/README.md) | [jiuwenbox-sandbox-isolation](jiuwenbox-sandbox-isolation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162161](../cve/CVE-2026-162161/README.md) | [ragflow-system-variables-pause](ragflow-system-variables-pause/) | 14 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-1624](../cve/CVE-2026-1624/README.md) | [dlink-dwr-m961-fibocom](dlink-dwr-m961-fibocom/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162408](../cve/CVE-2026-162408/README.md) | [comment-system-add-comment-pause](comment-system-add-comment-pause/) | 18 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | No ledger entry |
| [CVE-2026-162409](../cve/CVE-2026-162409/README.md) | [comment-system-update-comment-pause](comment-system-update-comment-pause/) | 18 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | No ledger entry |
| [CVE-2026-162410](../cve/CVE-2026-162410/README.md) | [comment-system-delete-comment-pause](comment-system-delete-comment-pause/) | 18 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | No ledger entry |
| [CVE-2026-162411](../cve/CVE-2026-162411/README.md) | [comment-system-add-reply-pause](comment-system-add-reply-pause/) | 18 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | No ledger entry |
| [CVE-2026-162412](../cve/CVE-2026-162412/README.md) | [comment-system-update-reply-pause](comment-system-update-reply-pause/) | 18 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | No ledger entry |
| [CVE-2026-162435](../cve/CVE-2026-162435/README.md) | [pangolin-segment-guard](pangolin-segment-guard/) | 17 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162530](../cve/CVE-2026-162530/README.md) | [featbit-access-token-writes-pause](featbit-access-token-writes-pause/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162531](../cve/CVE-2026-162531/README.md) | [opengrc-api-isolation](opengrc-api-isolation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162532](../cve/CVE-2026-162532/README.md) | [rustguac-direct-role-change-pause](rustguac-direct-role-change-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162534](../cve/CVE-2026-162534/README.md) | [piflow-skill-package-pause](piflow-skill-package-pause/) | 13 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162535](../cve/CVE-2026-162535/README.md) | [piflow-workspace-download-pause](piflow-workspace-download-pause/) | 14 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162547](../cve/CVE-2026-162547/README.md) | [krayin-private-import-storage](krayin-private-import-storage/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-162574](../cve/CVE-2026-162574/README.md) | [craftplan-password-registration-pause](craftplan-password-registration-pause/) | 13 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-1648](../cve/CVE-2026-1648/README.md) | [performance-monitor-curl-data](performance-monitor-curl-data/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-18053](../cve/CVE-2026-18053/README.md) | [memberdash-subscriber-account-takeover-via-idor-guard](memberdash-subscriber-account-takeover-via-idor-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-18353](../cve/CVE-2026-18353/README.md) | [pia-sbom-upload](pia-sbom-upload/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-18359](../cve/CVE-2026-18359/README.md) | [escriptorium-document-imports](escriptorium-document-imports/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-18436](../cve/CVE-2026-18436/README.md) | [mailerpress-revision-restore](mailerpress-revision-restore/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-18556](../cve/CVE-2026-18556/README.md) | [n-central-admin-authentication-guard](n-central-admin-authentication-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-18963](../cve/CVE-2026-18963/README.md) | [keycloak-reset-credentials-guard](keycloak-reset-credentials-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-19076](../cve/CVE-2026-19076/README.md) | [mattermost-account-switch-pause](mattermost-account-switch-pause/) | 11 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-19868](../cve/CVE-2026-19868/README.md) | [sonicos-sslvpn-alternate-authentication-guard](sonicos-sslvpn-alternate-authentication-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-19907](../cve/CVE-2026-19907/README.md) | [shipo-login-cookie-guard](shipo-login-cookie-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-19944](../cve/CVE-2026-19944/README.md) | [wp-crowdfunding-product-updates](wp-crowdfunding-product-updates/) | 16 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-20182](../cve/CVE-2026-20182/README.md) | [cisco-sd-wan-administrative-takeover-guard](cisco-sd-wan-administrative-takeover-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-20253](../cve/CVE-2026-20253/README.md) | [splunk-postgresql-sidecar-file-write-guard](splunk-postgresql-sidecar-file-write-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-20320](../cve/CVE-2026-20320/README.md) | [cisco-broadworks-oci-xml-parser-file-disclosure-guard](cisco-broadworks-oci-xml-parser-file-disclosure-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-20896](../cve/CVE-2026-20896/README.md) | [gitea-proxy-user-field](gitea-proxy-user-field/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-21589](../cve/CVE-2026-21589/README.md) | [atlassian-data-center-root-directory-file-access-guard](atlassian-data-center-root-directory-file-access-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-2168](../cve/CVE-2026-2168/README.md) | [dlink-dwr-m921-quectel](dlink-dwr-m921-quectel/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-2169](../cve/CVE-2026-2169/README.md) | [dlink-dwr-m921-fibocom](dlink-dwr-m921-fibocom/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-21723](../cve/CVE-2026-21723/README.md) | [grafana-template-testing-pause](grafana-template-testing-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-21726](../cve/CVE-2026-21726/README.md) | [loki-rules-namespace](loki-rules-namespace/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-21858](../cve/CVE-2026-21858/README.md) | [n8n-public-form-file-provenance-guard](n8n-public-form-file-provenance-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-22311](../cve/CVE-2026-22311/README.md) | [jtl-wawi-client-address-reservation](jtl-wawi-client-address-reservation/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-2262](../cve/CVE-2026-2262/README.md) | [easy-appointments-rest-blocks](easy-appointments-rest-blocks/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-2301](../cve/CVE-2026-2301/README.md) | [post-duplicator-rest-duplicate](post-duplicator-rest-duplicate/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-2307](../cve/CVE-2026-2307/README.md) | [elementor-rest-user-pause](elementor-rest-user-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-2325](../cve/CVE-2026-2325/README.md) | [mattermost-meeting-submissions](mattermost-meeting-submissions/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-23693](../cve/CVE-2026-23693/README.md) | [elementskit-mailchimp](elementskit-mailchimp/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-23734](../cve/CVE-2026-23734/README.md) | [xwiki-ssx-jsx-resource-path-guard](xwiki-ssx-jsx-resource-path-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-2375](../cve/CVE-2026-2375/README.md) | [app-builder-rest-registration](app-builder-rest-registration/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-24059](../cve/CVE-2026-24059/README.md) | [gitea-user-runner-registration-pause](gitea-user-runner-registration-pause/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-2495](../cve/CVE-2026-2495/README.md) | [wpnakama-board](wpnakama-board/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-2550](../cve/CVE-2026-2550/README.md) | [iptime-a6004mx-management](iptime-a6004mx-management/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-25939](../cve/CVE-2026-25939/README.md) | [fuxa-scheduler-write-guard](fuxa-scheduler-write-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-26234](../cve/CVE-2026-26234/README.md) | [jung-visu-forwarded-authority](jung-visu-forwarded-authority/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-2707](../cve/CVE-2026-2707/README.md) | [weforms-form-entries](weforms-form-entries/) | 16 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-27175](../cve/CVE-2026-27175/README.md) | [majordomo-rc-endpoint-command-guard](majordomo-rc-endpoint-command-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2026-27305](../cve/CVE-2026-27305/README.md) | [coldfusion-file-read-path-guard](coldfusion-file-read-path-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-27659](../cve/CVE-2026-27659/README.md) | [mattermost-policy-activation](mattermost-policy-activation/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-27760](../cve/CVE-2026-27760/README.md) | [opencats-installer-ajax-payload-guard](opencats-installer-ajax-payload-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-28318](../cve/CVE-2026-28318/README.md) | [solarwinds-serv-u-deflate-request-guard](solarwinds-serv-u-deflate-request-guard/) | 9 | 4 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-28377](../cve/CVE-2026-28377/README.md) | [tempo-configuration-status](tempo-configuration-status/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-29019](../cve/CVE-2026-29019/README.md) | [screentinker-ai-request-guard](screentinker-ai-request-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-2955](../cve/CVE-2026-2955/README.md) | [aiwu-client-chain](aiwu-client-chain/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-2992](../cve/CVE-2026-2992/README.md) | [kivicare-clinic-wizard](kivicare-clinic-wizard/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-3025](../cve/CVE-2026-3025/README.md) | [shuoren-example-node-service](shuoren-example-node-service/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-30778](../cve/CVE-2026-30778/README.md) | [skywalking-oap-config-dump](skywalking-oap-config-dump/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-31278](../cve/CVE-2026-31278/README.md) | [biostar-directory-settings-pause](biostar-directory-settings-pause/) | 24 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-3141](../cve/CVE-2026-3141/README.md) | [formgent-response-attachments](formgent-response-attachments/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-3199](../cve/CVE-2026-3199/README.md) | [sonatype-nexus-task-component-guard](sonatype-nexus-task-component-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-32858](../cve/CVE-2026-32858/README.md) | [serverkit-workspace-creation-guard](serverkit-workspace-creation-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-33017](../cve/CVE-2026-33017/README.md) | [langflow-stored-flow-replacement-guard](langflow-stored-flow-replacement-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-3325](../cve/CVE-2026-3325/README.md) | [megacms-province-post](megacms-province-post/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-3335](../cve/CVE-2026-3335/README.md) | [canto-copy-media-posts](canto-copy-media-posts/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-33439](../cve/CVE-2026-33439/README.md) | [openam-jato-clientsession-deserialization-rce-guard](openam-jato-clientsession-deserialization-rce-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-3454](../cve/CVE-2026-3454/README.md) | [generateblocks-dynamic-tags](generateblocks-dynamic-tags/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34790](../cve/CVE-2026-34790/README.md) | [endian-backup](endian-backup/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34791](../cve/CVE-2026-34791/README.md) | [endian-logs-proxy](endian-logs-proxy/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34792](../cve/CVE-2026-34792/README.md) | [endian-logs-clamav](endian-logs-clamav/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34793](../cve/CVE-2026-34793/README.md) | [endian-logs-firewall](endian-logs-firewall/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34794](../cve/CVE-2026-34794/README.md) | [endian-logs-ids](endian-logs-ids/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34795](../cve/CVE-2026-34795/README.md) | [endian-logs-log](endian-logs-log/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34796](../cve/CVE-2026-34796/README.md) | [endian-logs-openvpn](endian-logs-openvpn/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34797](../cve/CVE-2026-34797/README.md) | [endian-logs-smtp](endian-logs-smtp/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34798](../cve/CVE-2026-34798/README.md) | [endian-routing](endian-routing/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34799](../cve/CVE-2026-34799/README.md) | [endian-dnsmasq-hosts](endian-dnsmasq-hosts/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34800](../cve/CVE-2026-34800/README.md) | [endian-uplinkeditor](endian-uplinkeditor/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34801](../cve/CVE-2026-34801/README.md) | [endian-dhcp-fixed-leases](endian-dhcp-fixed-leases/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34802](../cve/CVE-2026-34802/README.md) | [endian-salearn](endian-salearn/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34803](../cve/CVE-2026-34803/README.md) | [endian-qos-classes](endian-qos-classes/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34804](../cve/CVE-2026-34804/README.md) | [endian-qos-rules](endian-qos-rules/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34805](../cve/CVE-2026-34805/README.md) | [endian-dnat](endian-dnat/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34806](../cve/CVE-2026-34806/README.md) | [endian-snat](endian-snat/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34807](../cve/CVE-2026-34807/README.md) | [endian-incoming](endian-incoming/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34808](../cve/CVE-2026-34808/README.md) | [endian-outgoingfw](endian-outgoingfw/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34809](../cve/CVE-2026-34809/README.md) | [endian-zonefw](endian-zonefw/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34810](../cve/CVE-2026-34810/README.md) | [endian-vpnfw](endian-vpnfw/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34811](../cve/CVE-2026-34811/README.md) | [endian-xtaccess](endian-xtaccess/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34812](../cve/CVE-2026-34812/README.md) | [endian-proxypolicy](endian-proxypolicy/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34813](../cve/CVE-2026-34813/README.md) | [endian-proxyuser](endian-proxyuser/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34814](../cve/CVE-2026-34814/README.md) | [endian-proxygroup](endian-proxygroup/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34815](../cve/CVE-2026-34815/README.md) | [endian-smtpdomains](endian-smtpdomains/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34816](../cve/CVE-2026-34816/README.md) | [endian-smtpscan-domainrouting](endian-smtpscan-domainrouting/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34817](../cve/CVE-2026-34817/README.md) | [endian-smtprouting](endian-smtprouting/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34818](../cve/CVE-2026-34818/README.md) | [endian-dnsmasq-localdomains](endian-dnsmasq-localdomains/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34819](../cve/CVE-2026-34819/README.md) | [endian-openvpnclient](endian-openvpnclient/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34820](../cve/CVE-2026-34820/README.md) | [endian-ipsec](endian-ipsec/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34821](../cve/CVE-2026-34821/README.md) | [endian-vpnauthentication-user](endian-vpnauthentication-user/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34822](../cve/CVE-2026-34822/README.md) | [endian-ca-certificate](endian-ca-certificate/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34823](../cve/CVE-2026-34823/README.md) | [endian-password-web](endian-password-web/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-34908](../cve/CVE-2026-34908/README.md) | [unifi-os-configuration-request-guard](unifi-os-configuration-request-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-34909](../cve/CVE-2026-34909/README.md) | [unifi-os-file-path-guard](unifi-os-file-path-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-34910](../cve/CVE-2026-34910/README.md) | [unifi-os-command-input-guard](unifi-os-command-input-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-34959](../cve/CVE-2026-34959/README.md) | [adminer-reserve-prefix](adminer-reserve-prefix/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-35023](../cve/CVE-2026-35023/README.md) | [wimi-preview-page](wimi-preview-page/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-35223](../cve/CVE-2026-35223/README.md) | [joomla-configuration-web-service-guard](joomla-configuration-web-service-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-35672](../cve/CVE-2026-35672/README.md) | [phpmyfaq-v4-create-posts](phpmyfaq-v4-create-posts/) | 23 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-35675](../cve/CVE-2026-35675/README.md) | [phpmyfaq-password-updates](phpmyfaq-password-updates/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-35676](../cve/CVE-2026-35676/README.md) | [phpmyfaq-script-password-updates](phpmyfaq-script-password-updates/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-3569](../cve/CVE-2026-3569/README.md) | [liaison-site-prober-logs](liaison-site-prober-logs/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-35867](../cve/CVE-2026-35867/README.md) | [lblink-client-limits-pause](lblink-client-limits-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-3595](../cve/CVE-2026-3595/README.md) | [riaxe-rest-customer-delete](riaxe-rest-customer-delete/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-3599](../cve/CVE-2026-3599/README.md) | [riaxe-rest-cart](riaxe-rest-cart/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-3616](../cve/CVE-2026-3616/README.md) | [jeson-crm-customer-edit](jeson-crm-customer-edit/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-36356](../cve/CVE-2026-36356/README.md) | [meig-forge-slt711-remote-access-command-guard](meig-forge-slt711-remote-access-command-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2026-3641](../cve/CVE-2026-3641/README.md) | [appmax-order-webhook](appmax-order-webhook/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-3818](../cve/CVE-2026-3818/README.md) | [tiandy-easy7-cms-db](tiandy-easy7-cms-db/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-3844](../cve/CVE-2026-3844/README.md) | [breeze-cache-upload-request-guard](breeze-cache-upload-request-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-38820](../cve/CVE-2026-38820/README.md) | [opennds-preauthentication](opennds-preauthentication/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-39813](../cve/CVE-2026-39813/README.md) | [fortisandbox-jrpc-path-guard](fortisandbox-jrpc-path-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-39987](../cve/CVE-2026-39987/README.md) | **Do not deploy.** [Source](../cve/CVE-2026-39987/http-request-filter/src/lib.rs) · The HTTP write fixture cannot establish authentication of a terminal WebSocket. | 0 | 0 | unavailable | unavailable | unmeasured | unmeasured | compile only | pending |
| [CVE-2026-40040](../cve/CVE-2026-40040/README.md) | [pachno-file-upload](pachno-file-upload/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-4019](../cve/CVE-2026-4019/README.md) | [complianz-consent-area](complianz-consent-area/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-4020](../cve/CVE-2026-4020/README.md) | [gravity-smtp-test-data](gravity-smtp-test-data/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-40383](../cve/CVE-2026-40383/README.md) | [joomla-htmlview-layout-guard](joomla-htmlview-layout-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-40452](../cve/CVE-2026-40452/README.md) | [iotdb-fast-last-query](iotdb-fast-last-query/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-40853](../cve/CVE-2026-40853/README.md) | [apache-batik-svgfont-metadata-guard](apache-batik-svgfont-metadata-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-40865](../cve/CVE-2026-40865/README.md) | [horilla-employee-files](horilla-employee-files/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-40933](../cve/CVE-2026-40933/README.md) | [flowise-rce-via-mcp-adapters-guard](flowise-rce-via-mcp-adapters-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-41084](../cve/CVE-2026-41084/README.md) | [airflow-bulk-task-instance-dag-guard](airflow-bulk-task-instance-dag-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-41176](../cve/CVE-2026-41176/README.md) | [rclone-options-set-access-guard](rclone-options-set-access-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-41268](../cve/CVE-2026-41268/README.md) | [flowise-parameter-override-bypass-guard](flowise-parameter-override-bypass-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-41460](../cve/CVE-2026-41460/README.md) | [socialengine-member-lookup](socialengine-member-lookup/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-41461](../cve/CVE-2026-41461/README.md) | [socialengine-link-preview](socialengine-link-preview/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-41679](../cve/CVE-2026-41679/README.md) | [paperclip-rce-via-import-payload-guard](paperclip-rce-via-import-payload-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-41940](../cve/CVE-2026-41940/README.md) | [cpanel-and-whm-login-flow-authentication-bypass-guard](cpanel-and-whm-login-flow-authentication-bypass-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-42016](../cve/CVE-2026-42016/README.md) | [jfrog-artifactory-token-scope-confusion-guard](jfrog-artifactory-token-scope-confusion-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-4220](../cve/CVE-2026-4220/README.md) | [integrated-platform-page-image](integrated-platform-page-image/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-42208](../cve/CVE-2026-42208/README.md) | [litellm-proxy-api-key-sql-guard](litellm-proxy-api-key-sql-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-42252](../cve/CVE-2026-42252/README.md) | [airflow-dagrun-conf-template-guard](airflow-dagrun-conf-template-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 16 | 10 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-4226](../cve/CVE-2026-4226/README.md) | [lblink-wr9000-virtual-config](lblink-wr9000-virtual-config/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-4227](../cve/CVE-2026-4227/README.md) | [lblink-wr9000-hidden-ssid](lblink-wr9000-hidden-ssid/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-42271](../cve/CVE-2026-42271/README.md) | [litellm-mcp-stdio-test-request-guard](litellm-mcp-stdio-test-request-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-4228](../cve/CVE-2026-4228/README.md) | [lblink-wr9000-wireless](lblink-wr9000-wireless/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-4232](../cve/CVE-2026-4232/README.md) | [tiandy-platform-authority-read](tiandy-platform-authority-read/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-4246](../cve/CVE-2026-4246/README.md) | [elementskit-advanced-search](elementskit-advanced-search/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-4290](../cve/CVE-2026-4290/README.md) | [wp-travel-guide-item](wp-travel-guide-item/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-44578](../cve/CVE-2026-44578/README.md) | **Do not deploy.** [next-js-websocket-url-guard](next-js-websocket-url-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-44929](../cve/CVE-2026-44929/README.md) | [ssrf-in-apache-batik-guard](ssrf-in-apache-batik-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-45434](../cve/CVE-2026-45434/README.md) | [ofbiz-password-change-access-guard](ofbiz-password-change-access-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-46365](../cve/CVE-2026-46365/README.md) | [phpmyfaq-tag-removal](phpmyfaq-tag-removal/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-46442](../cve/CVE-2026-46442/README.md) | [flowise-node-custom-function-request-guard](flowise-node-custom-function-request-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-4664](../cve/CVE-2026-4664/README.md) | [ivole-review-submission](ivole-review-submission/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-46817](../cve/CVE-2026-46817/README.md) | [oracle-ebs-payments-file-transmission-guard](oracle-ebs-payments-file-transmission-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-47096](../cve/CVE-2026-47096/README.md) | [helo-plus-configuration](helo-plus-configuration/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-48282](../cve/CVE-2026-48282/README.md) | [coldfusion-code-execution-path-guard](coldfusion-code-execution-path-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-48356](../cve/CVE-2026-48356/README.md) | [adobe-commerce-unrestricted-file-upload-guard](adobe-commerce-unrestricted-file-upload-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-48710](../cve/CVE-2026-48710/README.md) | [starlette-host-header-validation-guard](starlette-host-header-validation-guard/) | 7 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-48907](../cve/CVE-2026-48907/README.md) | [jce-executable-upload-guard](jce-executable-upload-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-48908](../cve/CVE-2026-48908/README.md) | [sp-page-builder-rce-guard](sp-page-builder-rce-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-48939](../cve/CVE-2026-48939/README.md) | [icagenda-php-upload-guard](icagenda-php-upload-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-49236](../cve/CVE-2026-49236/README.md) | [apache-batik-xml-base-origin-guard](apache-batik-xml-base-origin-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-49447](../cve/CVE-2026-49447/README.md) | [cosmos-constellation-public-devices](cosmos-constellation-public-devices/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-4955](../cve/CVE-2026-4955/README.md) | [streamax-operate-statistics](streamax-operate-statistics/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-5013](../cve/CVE-2026-5013/README.md) | [elecv2p-store-item](elecv2p-store-item/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-50221](../cve/CVE-2026-50221/README.md) | [swift-reserve-update-fields](swift-reserve-update-fields/) | 36 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-50743](../cve/CVE-2026-50743/README.md) | [revive-zone-linking-pause](revive-zone-linking-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-5117](../cve/CVE-2026-5117/README.md) | [everest-forms-site-assistant-pause](everest-forms-site-assistant-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-5217](../cve/CVE-2026-5217/README.md) | [optimole-optimization-operation](optimole-optimization-operation/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-5261](../cve/CVE-2026-5261/README.md) | [inforcenter-base-handler](inforcenter-base-handler/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-53539](../cve/CVE-2026-53539/README.md) | [python-multipart-semicolon-querystring-guard](python-multipart-semicolon-querystring-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-5430](../cve/CVE-2026-5430/README.md) | [wso2-jwt-algorithm-guard](wso2-jwt-algorithm-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-54415](../cve/CVE-2026-54415/README.md) | [azuriom-server-and-azlink](azuriom-server-and-azlink/) | 39 | 21 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-5464](../cve/CVE-2026-5464/README.md) | [exactmetrics-onboarding-connect](exactmetrics-onboarding-connect/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-55496](../cve/CVE-2026-55496/README.md) | [cloudreve-user-search](cloudreve-user-search/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56138](../cve/CVE-2026-56138/README.md) | [ail-item-diff-pause](ail-item-diff-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56216](../cve/CVE-2026-56216/README.md) | [capgo-functions-key-creation](capgo-functions-key-creation/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56222](../cve/CVE-2026-56222/README.md) | [capgo-role-binding-post](capgo-role-binding-post/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56226](../cve/CVE-2026-56226/README.md) | [capgo-organization-list](capgo-organization-list/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56230](../cve/CVE-2026-56230/README.md) | [capgo-limited-key-field](capgo-limited-key-field/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56234](../cve/CVE-2026-56234/README.md) | [capgo-compliance-rpc-pause](capgo-compliance-rpc-pause/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56238](../cve/CVE-2026-56238/README.md) | [capgo-global-stats-pause](capgo-global-stats-pause/) | 21 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56245](../cve/CVE-2026-56245/README.md) | [capgo-build-time-accounting](capgo-build-time-accounting/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56246](../cve/CVE-2026-56246/README.md) | [capgo-organization-removals](capgo-organization-removals/) | 17 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56249](../cve/CVE-2026-56249/README.md) | [capgo-channel-creation](capgo-channel-creation/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56252](../cve/CVE-2026-56252/README.md) | [capgo-webhook-test-pause](capgo-webhook-test-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56255](../cve/CVE-2026-56255/README.md) | [capgo-demo-app-create](capgo-demo-app-create/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56280](../cve/CVE-2026-56280/README.md) | [capgo-build-stream-reads](capgo-build-stream-reads/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56284](../cve/CVE-2026-56284/README.md) | [capgo-total-metrics](capgo-total-metrics/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56287](../cve/CVE-2026-56287/README.md) | [fineract-client-list-pause](fineract-client-list-pause/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56290](../cve/CVE-2026-56290/README.md) | [page-builder-ck-executable-upload-guard](page-builder-ck-executable-upload-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-56291](../cve/CVE-2026-56291/README.md) | [balbooa-forms-executable-upload-guard](balbooa-forms-executable-upload-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-56303](../cve/CVE-2026-56303/README.md) | [capgo-key-lookup-pause](capgo-key-lookup-pause/) | 21 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56307](../cve/CVE-2026-56307/README.md) | [capgo-device-pagination-pause](capgo-device-pagination-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56309](../cve/CVE-2026-56309/README.md) | [capgo-attachment-upload-pause](capgo-attachment-upload-pause/) | 21 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56310](../cve/CVE-2026-56310/README.md) | [capgo-organization-members-read](capgo-organization-members-read/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56318](../cve/CVE-2026-56318/README.md) | [capgo-password-compliance](capgo-password-compliance/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56319](../cve/CVE-2026-56319/README.md) | [capgo-statistics-app-read](capgo-statistics-app-read/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56320](../cve/CVE-2026-56320/README.md) | [capgo-device-creation](capgo-device-creation/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56321](../cve/CVE-2026-56321/README.md) | [capgo-role-binding-reads](capgo-role-binding-reads/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56323](../cve/CVE-2026-56323/README.md) | [capgo-channel-self-read](capgo-channel-self-read/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56331](../cve/CVE-2026-56331/README.md) | [capgo-invitation-acceptance](capgo-invitation-acceptance/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-56337](../cve/CVE-2026-56337/README.md) | [capgo-app-existence-rpc](capgo-app-existence-rpc/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-5696](../cve/CVE-2026-5696/README.md) | [microweber-settings-view](microweber-settings-view/) | 13 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-5737](../cve/CVE-2026-5737/README.md) | [independent-analytics-search](independent-analytics-search/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-5765](../cve/CVE-2026-5765/README.md) | [essential-real-estate-saved-search-object-injection-guard](essential-real-estate-saved-search-object-injection-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-5779](../cve/CVE-2026-5779/README.md) | [minerva-profile-update](minerva-profile-update/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-5780](../cve/CVE-2026-5780/README.md) | [minerva-operator-view](minerva-operator-view/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-5781](../cve/CVE-2026-5781/README.md) | [minerva-operator-update](minerva-operator-update/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-57821](../cve/CVE-2026-57821/README.md) | [fineract-office-list-pause](fineract-office-list-pause/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-57994](../cve/CVE-2026-57994/README.md) | [phpmyfaq-public-faq-read-pause](phpmyfaq-public-faq-read-pause/) | 41 | 24 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-57996](../cve/CVE-2026-57996/README.md) | [phpmyfaq-admin-user-add-pause](phpmyfaq-admin-user-add-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-58001](../cve/CVE-2026-58001/README.md) | [avideo-light-edit-reads-pause](avideo-light-edit-reads-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-59076](../cve/CVE-2026-59076/README.md) | [edito-cms-profile-resource-pause](edito-cms-profile-resource-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-59341](../cve/CVE-2026-59341/README.md) | [sealedsecrets-public-tools-pause](sealedsecrets-public-tools-pause/) | 18 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-59774](../cve/CVE-2026-59774/README.md) | [gitea-org-mode-renderer-guard](gitea-org-mode-renderer-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-60004](../cve/CVE-2026-60004/README.md) | [gitea-diffpatch-api-git-hook-execution-guard](gitea-diffpatch-api-git-hook-execution-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-60009](../cve/CVE-2026-60009/README.md) | [theia-http-file-upload](theia-http-file-upload/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-61447](../cve/CVE-2026-61447/README.md) | [praisonai-rce-via-codeagent-execute-python-guard](praisonai-rce-via-codeagent-execute-python-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-61451](../cve/CVE-2026-61451/README.md) | [grav-api-password-recovery-pause](grav-api-password-recovery-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-61511](../cve/CVE-2026-61511/README.md) | [vbulletin-eval-injection-in-the-template-runtime-guard](vbulletin-eval-injection-in-the-template-runtime-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-61891](../cve/CVE-2026-61891/README.md) | [theia-file-downloads](theia-file-downloads/) | 17 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-62071](../cve/CVE-2026-62071/README.md) | [wordpress-file-upload-plugin-sql-injection-guard](wordpress-file-upload-plugin-sql-injection-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-6227](../cve/CVE-2026-6227/README.md) | [backwpup-read-block](backwpup-read-block/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-63030](../cve/CVE-2026-63030/README.md) | [wordpress-rest-batch-route-and-sql-guard](wordpress-rest-batch-route-and-sql-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-63044](../cve/CVE-2026-63044/README.md) | [inlong-node-connection-test-pause](inlong-node-connection-test-pause/) | 9 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-63307](../cve/CVE-2026-63307/README.md) | [chat2db-datasource-detail-pause](chat2db-datasource-detail-pause/) | 15 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-63655](../cve/CVE-2026-63655/README.md) | [tsparticles-mcp-unbounded-request-body-guard](tsparticles-mcp-unbounded-request-body-guard/) | 7 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-6378](../cve/CVE-2026-6378/README.md) | [maxiblocks-style-card](maxiblocks-style-card/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-64618](../cve/CVE-2026-64618/README.md) | [fineract-advanced-search-pause](fineract-advanced-search-pause/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-6483](../cve/CVE-2026-6483/README.md) | [wavlink-wl-wn530h4-internet-cgi-command-guard](wavlink-wl-wn530h4-internet-cgi-command-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-64849](../cve/CVE-2026-64849/README.md) | [mlflow-ssrf-in-webhook-delivery-guard](mlflow-ssrf-in-webhook-delivery-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-6565](../cve/CVE-2026-6565/README.md) | [style-kits-token-save](style-kits-token-save/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-6566](../cve/CVE-2026-6566/README.md) | [nextgen-image-removal](nextgen-image-removal/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-65874](../cve/CVE-2026-65874/README.md) | [fineract-center-datatable-read-pause](fineract-center-datatable-read-pause/) | 24 | 13 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-66066](../cve/CVE-2026-66066/README.md) | [rails-active-storage-libvips-input-guard](rails-active-storage-libvips-input-guard/) | 30 | 11 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-66139](../cve/CVE-2026-66139/README.md) | [zaqar-extra-spec-field](zaqar-extra-spec-field/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-6673](../cve/CVE-2026-6673/README.md) | [mattermost-jira-install-post](mattermost-jira-install-post/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-67260](../cve/CVE-2026-67260/README.md) | [airflow-awaiting-input-kwargs-guard](airflow-awaiting-input-kwargs-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-67444](../cve/CVE-2026-67444/README.md) | [hubleys-upload-content-type-guard](hubleys-upload-content-type-guard/) | 5 | 2 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-67587](../cve/CVE-2026-67587/README.md) | [airflow-task-sdk-callback-guard](airflow-task-sdk-callback-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-67601](../cve/CVE-2026-67601/README.md) | [rotor-image-resolution-guard](rotor-image-resolution-guard/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-68905](../cve/CVE-2026-68905/README.md) | [hugo-blog-ai-proxy-access-guard](hugo-blog-ai-proxy-access-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-68982](../cve/CVE-2026-68982/README.md) | [airflow-celery-callback-guard](airflow-celery-callback-guard/) | 3 | 1 | passed | pending | both decisions | passed | listener | blocked |
| [CVE-2026-6909](../cve/CVE-2026-6909/README.md) | [atutor-upgrade-script](atutor-upgrade-script/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-69091](../cve/CVE-2026-69091/README.md) | [admidio-forum-module](admidio-forum-module/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-69093](../cve/CVE-2026-69093/README.md) | [admidio-report-preferences](admidio-report-preferences/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-6956](../cve/CVE-2026-6956/README.md) | [atutor-install-script](atutor-install-script/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-6973](../cve/CVE-2026-6973/README.md) | [ivanti-epmm-administrative-input-guard](ivanti-epmm-administrative-input-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-7004](../cve/CVE-2026-7004/README.md) | [synapps-session-link-pause](synapps-session-link-pause/) | 13 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-71192](../cve/CVE-2026-71192/README.md) | [swift-s3api-copy-fields](swift-s3api-copy-fields/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-71198](../cve/CVE-2026-71198/README.md) | [glance-location-add-pause](glance-location-add-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-71395](../cve/CVE-2026-71395/README.md) | [apache-fop-hyphenation-deserialization-guard](apache-fop-hyphenation-deserialization-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-71445](../cve/CVE-2026-71445/README.md) | [ail-tag-additions](ail-tag-additions/) | 13 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-71519](../cve/CVE-2026-71519/README.md) | [prestashop-webservice-customer-records-guard](prestashop-webservice-customer-records-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-71531](../cve/CVE-2026-71531/README.md) | [prestashop-webservice-scope-override-guard](prestashop-webservice-scope-override-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-71976](../cve/CVE-2026-71976/README.md) | [myshop-footer-editor](myshop-footer-editor/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-71977](../cve/CVE-2026-71977/README.md) | [instatic-fragment-guard](instatic-fragment-guard/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-72002](../cve/CVE-2026-72002/README.md) | [homarr-mcp-authorization](homarr-mcp-authorization/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-72574](../cve/CVE-2026-72574/README.md) | [pico-forwarded-url-fields](pico-forwarded-url-fields/) | 21 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-72582](../cve/CVE-2026-72582/README.md) | [fastschema-local-recovery](fastschema-local-recovery/) | 13 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-72588](../cve/CVE-2026-72588/README.md) | [checkmate-recovery-requests](checkmate-recovery-requests/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-72589](../cve/CVE-2026-72589/README.md) | [crontab-ui-database-import](crontab-ui-database-import/) | 13 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-72590](../cve/CVE-2026-72590/README.md) | [crontab-ui-schedule-get](crontab-ui-schedule-get/) | 13 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-72591](../cve/CVE-2026-72591/README.md) | [koito-album-image-changes](koito-album-image-changes/) | 14 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7273](../cve/CVE-2026-7273/README.md) | [zyxel-gs1900-cgi-request-guard](zyxel-gs1900-cgi-request-guard/) | 9 | 3 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-72825](../cve/CVE-2026-72825/README.md) | [grav-twig-allowlist-pause](grav-twig-allowlist-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-72856](../cve/CVE-2026-72856/README.md) | [budibase-tenant-owner-change-pause](budibase-tenant-owner-change-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7288](../cve/CVE-2026-7288/README.md) | [dlink-dir825m-vpn-form](dlink-dir825m-vpn-form/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7289](../cve/CVE-2026-7289/README.md) | [dlink-dir825m-wan-form](dlink-dir825m-wan-form/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-73058](../cve/CVE-2026-73058/README.md) | [stoatchat-proxy-embed-pause](stoatchat-proxy-embed-pause/) | 40 | 24 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-73160](../cve/CVE-2026-73160/README.md) | [cti-transmute-misp-fetches](cti-transmute-misp-fetches/) | 20 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-73162](../cve/CVE-2026-73162/README.md) | [cti-transmute-account-links](cti-transmute-account-links/) | 32 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-73405](../cve/CVE-2026-73405/README.md) | [vulnerability-lookup-topic-subscriptions](vulnerability-lookup-topic-subscriptions/) | 15 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-73628](../cve/CVE-2026-73628/README.md) | [serendipity-clean-search](serendipity-clean-search/) | 14 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7369](../cve/CVE-2026-7369/README.md) | [php-hr-profile-submit-guard](php-hr-profile-submit-guard/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7459](../cve/CVE-2026-7459/README.md) | [simple-history-event-reactions](simple-history-event-reactions/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75064](../cve/CVE-2026-75064/README.md) | [mmgis-mission-clone-guard](mmgis-mission-clone-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75065](../cve/CVE-2026-75065/README.md) | [mmgis-general-options-guard](mmgis-general-options-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75066](../cve/CVE-2026-75066/README.md) | [mmgis-account-update-guard](mmgis-account-update-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75067](../cve/CVE-2026-75067/README.md) | [mmgis-account-recovery-link-guard](mmgis-account-recovery-link-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75068](../cve/CVE-2026-75068/README.md) | [mmgis-mission-removal-guard](mmgis-mission-removal-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75069](../cve/CVE-2026-75069/README.md) | [mmgis-draw-file-read-guard](mmgis-draw-file-read-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75070](../cve/CVE-2026-75070/README.md) | [mmgis-draw-aggregation-guard](mmgis-draw-aggregation-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75071](../cve/CVE-2026-75071/README.md) | [mmgis-draw-history-guard](mmgis-draw-history-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75072](../cve/CVE-2026-75072/README.md) | [mmgis-file-keyword-change-guard](mmgis-file-keyword-change-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75073](../cve/CVE-2026-75073/README.md) | [mmgis-draw-merge-guard](mmgis-draw-merge-guard/) | 11 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75074](../cve/CVE-2026-75074/README.md) | [mmgis-draw-metadata-guard](mmgis-draw-metadata-guard/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75105](../cve/CVE-2026-75105/README.md) | [phpipam-temporary-share-pages-pause](phpipam-temporary-share-pages-pause/) | 40 | 24 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75157](../cve/CVE-2026-75157/README.md) | [airflow-queued-event-edit-guard](airflow-queued-event-edit-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-7534](../cve/CVE-2026-7534/README.md) | [sumo-reward-earnings-pause](sumo-reward-earnings-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-75650](../cve/CVE-2026-75650/README.md) | [adobe-commerce-template-engine-rce-guard](adobe-commerce-template-engine-rce-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-75869](../cve/CVE-2026-75869/README.md) | [manageengine-ddi-central-dns-suffix-guard](manageengine-ddi-central-dns-suffix-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-75919](../cve/CVE-2026-75919/README.md) | [phpmyfaq-setup-actions-pause](phpmyfaq-setup-actions-pause/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-76009](../cve/CVE-2026-76009/README.md) | [nextcart-store-migration-pause](nextcart-store-migration-pause/) | 21 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7615](../cve/CVE-2026-7615/README.md) | [widget-context-save](widget-context-save/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-76175](../cve/CVE-2026-76175/README.md) | [ocsreports-saved-query-list](ocsreports-saved-query-list/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-76176](../cve/CVE-2026-76176/README.md) | [ocsreports-duplicate-administration](ocsreports-duplicate-administration/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-76177](../cve/CVE-2026-76177/README.md) | [ocsreports-deployment-activation](ocsreports-deployment-activation/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-76178](../cve/CVE-2026-76178/README.md) | [ocsreports-notification-template](ocsreports-notification-template/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-76209](../cve/CVE-2026-76209/README.md) | [phpmyfaq-api-registration-pause](phpmyfaq-api-registration-pause/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7638](../cve/CVE-2026-7638/README.md) | [app-builder-avatar-post](app-builder-avatar-post/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-76418](../cve/CVE-2026-76418/README.md) | [cisco-asa-and-ftd-ssl-vpn-request-guard](cisco-asa-and-ftd-ssl-vpn-request-guard/) | 5 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-76460](../cve/CVE-2026-76460/README.md) | [cisco-ise-privileged-api-guard](cisco-ise-privileged-api-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-76504](../cve/CVE-2026-76504/README.md) | [cisco-sd-wan-manager-admin-api-guard](cisco-sd-wan-manager-admin-api-guard/) | 9 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-76519](../cve/CVE-2026-76519/README.md) | [cisco-secure-email-gateway-file-write-guard](cisco-secure-email-gateway-file-write-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-76643](../cve/CVE-2026-76643/README.md) | [leantime-file-get-guard](leantime-file-get-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7675](../cve/CVE-2026-7675/README.md) | [libituo-apply-settings](libituo-apply-settings/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7694](../cve/CVE-2026-7694/README.md) | [acrel-ecems-electrical-statistics](acrel-ecems-electrical-statistics/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7695](../cve/CVE-2026-7695/README.md) | [acrel-eems-electrical-statistics](acrel-eems-electrical-statistics/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7696](../cve/CVE-2026-7696/README.md) | [acrel-eems-web-uploads](acrel-eems-web-uploads/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7698](../cve/CVE-2026-7698/README.md) | [easy7-db-backup-settings](easy7-db-backup-settings/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-76981](../cve/CVE-2026-76981/README.md) | [adaudit-plus-second-order-sqli-guard](adaudit-plus-second-order-sqli-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-77164](../cve/CVE-2026-77164/README.md) | [nextcloud-circles-peer-input-pause](nextcloud-circles-peer-input-pause/) | 16 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7727](../cve/CVE-2026-7727/README.md) | [hoteam-pdm-data-service](hoteam-pdm-data-service/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-77604](../cve/CVE-2026-77604/README.md) | [code-graph-rag-mcp-file-read-path-guard](code-graph-rag-mcp-file-read-path-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-77648](../cve/CVE-2026-77648/README.md) | [glance-tasks-collection-pause](glance-tasks-collection-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-77690](../cve/CVE-2026-77690/README.md) | [zoho-manageengine-key-manager-plus-command-guard](zoho-manageengine-key-manager-plus-command-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-77806](../cve/CVE-2026-77806/README.md) | [spip-reserve-filter](spip-reserve-filter/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-77821](../cve/CVE-2026-77821/README.md) | [aiseo-bulk-update-pause](aiseo-bulk-update-pause/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-7834](../cve/CVE-2026-7834/README.md) | [iptime-nas1dual-advanced-misc](iptime-nas1dual-advanced-misc/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-78369](../cve/CVE-2026-78369/README.md) | [ransomlook-crypto-group-create-pause](ransomlook-crypto-group-create-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-78370](../cve/CVE-2026-78370/README.md) | [ransomlook-legacy-export-pause](ransomlook-legacy-export-pause/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-78372](../cve/CVE-2026-78372/README.md) | [ransomlook-comparison-pause](ransomlook-comparison-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-78378](../cve/CVE-2026-78378/README.md) | [ransomlook-named-lookups-pause](ransomlook-named-lookups-pause/) | 17 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-78387](../cve/CVE-2026-78387/README.md) | [ransomlook-config-pause](ransomlook-config-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-78551](../cve/CVE-2026-78551/README.md) | [ransomlook-login-pause](ransomlook-login-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-80183](../cve/CVE-2026-80183/README.md) | [keystone-role-assignment-list](keystone-role-assignment-list/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-80195](../cve/CVE-2026-80195/README.md) | [kimai-team-updates](kimai-team-updates/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-8037](../cve/CVE-2026-8037/README.md) | [progress-loadmaster-api-command-guard](progress-loadmaster-api-command-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-8074](../cve/CVE-2026-8074/README.md) | [mattermost-user-active-put](mattermost-user-active-put/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-81664](../cve/CVE-2026-81664/README.md) | [openfaas-system-telemetry](openfaas-system-telemetry/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-81729](../cve/CVE-2026-81729/README.md) | [dolibarr-rest-document-removal](dolibarr-rest-document-removal/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-8181](../cve/CVE-2026-8181/README.md) | [burst-statistics-privileged-request-guard](burst-statistics-privileged-request-guard/) | 4 | 2 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-81819](../cve/CVE-2026-81819/README.md) | [flowintel-user-assignments](flowintel-user-assignments/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-8198](../cve/CVE-2026-8198/README.md) | [logtivity-rest-options](logtivity-rest-options/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82030](../cve/CVE-2026-82030/README.md) | [invoice-ninja-oauth-pause](invoice-ninja-oauth-pause/) | 13 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82078](../cve/CVE-2026-82078/README.md) | [papercut-database-driver-guard](papercut-database-driver-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-82102](../cve/CVE-2026-82102/README.md) | [datastage-connector-url-guard](datastage-connector-url-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82262](../cve/CVE-2026-82262/README.md) | [logto-hook-test](logto-hook-test/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82278](../cve/CVE-2026-82278/README.md) | [bisheng-single-workflow-run](bisheng-single-workflow-run/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82279](../cve/CVE-2026-82279/README.md) | [hyperdx-team-administration](hyperdx-team-administration/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82282](../cve/CVE-2026-82282/README.md) | [atlantis-github-setup](atlantis-github-setup/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82284](../cve/CVE-2026-82284/README.md) | [quivr-chat-operations](quivr-chat-operations/) | 22 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82286](../cve/CVE-2026-82286/README.md) | [gpt-crawler-submissions](gpt-crawler-submissions/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82288](../cve/CVE-2026-82288/README.md) | [sd-webui-command-flags](sd-webui-command-flags/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82329](../cve/CVE-2026-82329/README.md) | [artifactory-administrative-access-guard](artifactory-administrative-access-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-8234](../cve/CVE-2026-8234/README.md) | [iptime-a8004t-basic-wireless](iptime-a8004t-basic-wireless/) | 14 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82504](../cve/CVE-2026-82504/README.md) | [vitec-ez-tv-aspx-upload-guard](vitec-ez-tv-aspx-upload-guard/) | 4 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-82650](../cve/CVE-2026-82650/README.md) | [siyuan-template-render](siyuan-template-render/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82657](../cve/CVE-2026-82657/README.md) | [admidio-forum-announcement-feeds](admidio-forum-announcement-feeds/) | 22 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82920](../cve/CVE-2026-82920/README.md) | [mattermost-access-policy-pause](mattermost-access-policy-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-82983](../cve/CVE-2026-82983/README.md) | [tables-share-list](tables-share-list/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-8335](../cve/CVE-2026-8335/README.md) | [aix-db-llm-output-pause](aix-db-llm-output-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-83625](../cve/CVE-2026-83625/README.md) | [supsystic-contact-forwarded-for](supsystic-contact-forwarded-for/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-84805](../cve/CVE-2026-84805/README.md) | [kimai-user-preferences](kimai-user-preferences/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-84807](../cve/CVE-2026-84807/README.md) | [kimai-default-team-creation](kimai-default-team-creation/) | 22 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-8499](../cve/CVE-2026-8499/README.md) | [helpfulcrowd-settings-pause](helpfulcrowd-settings-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-8502](../cve/CVE-2026-8502/README.md) | [learnpress-archive-rest](learnpress-archive-rest/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-85590](../cve/CVE-2026-85590/README.md) | [phpmyfaq-account-factor-changes](phpmyfaq-account-factor-changes/) | 17 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-85605](../cve/CVE-2026-85605/README.md) | [slink-image-comment-reads](slink-image-comment-reads/) | 14 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-85613](../cve/CVE-2026-85613/README.md) | [openpanel-favicon-reads](openpanel-favicon-reads/) | 13 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-85614](../cve/CVE-2026-85614/README.md) | [openpanel-site-checker-reads](openpanel-site-checker-reads/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-85632](../cve/CVE-2026-85632/README.md) | [sipay-woocommerce-payment-status-guard](sipay-woocommerce-payment-status-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-85700](../cve/CVE-2026-85700/README.md) | [onyx-custom-tool-reads](onyx-custom-tool-reads/) | 17 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-85706](../cve/CVE-2026-85706/README.md) | [gitlab-commits-api-file-read-guard](gitlab-commits-api-file-read-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-86590](../cve/CVE-2026-86590/README.md) | [eclipse-che-dashboard-data-resolver](eclipse-che-dashboard-data-resolver/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86671](../cve/CVE-2026-86671/README.md) | [che-workspace-resolvers-pause](che-workspace-resolvers-pause/) | 19 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86719](../cve/CVE-2026-86719/README.md) | [avideo-customize-user-switch-links](avideo-customize-user-switch-links/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86724](../cve/CVE-2026-86724/README.md) | [avideo-wallet-balance-changes](avideo-wallet-balance-changes/) | 12 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86733](../cve/CVE-2026-86733/README.md) | [snipe-it-admin-backup-imports](snipe-it-admin-backup-imports/) | 17 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86734](../cve/CVE-2026-86734/README.md) | [snipe-it-acceptance-submissions](snipe-it-acceptance-submissions/) | 12 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86737](../cve/CVE-2026-86737/README.md) | [snipe-it-asset-barcode-reads](snipe-it-asset-barcode-reads/) | 14 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86742](../cve/CVE-2026-86742/README.md) | [snipe-it-unaccepted-assets-pause](snipe-it-unaccepted-assets-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86747](../cve/CVE-2026-86747/README.md) | [snipe-it-acceptance-actions-pause](snipe-it-acceptance-actions-pause/) | 19 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86753](../cve/CVE-2026-86753/README.md) | [snipe-it-model-request-pause](snipe-it-model-request-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86759](../cve/CVE-2026-86759/README.md) | [snipe-it-hardware-history-pause](snipe-it-hardware-history-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86760](../cve/CVE-2026-86760/README.md) | [snipe-it-user-changes-pause](snipe-it-user-changes-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86764](../cve/CVE-2026-86764/README.md) | [snipe-it-assigned-components-pause](snipe-it-assigned-components-pause/) | 15 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86765](../cve/CVE-2026-86765/README.md) | [snipe-it-hardware-update-pause](snipe-it-hardware-update-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86766](../cve/CVE-2026-86766/README.md) | [snipe-it-consumable-checkout-pause](snipe-it-consumable-checkout-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86767](../cve/CVE-2026-86767/README.md) | [snipe-it-requested-hardware-pause](snipe-it-requested-hardware-pause/) | 13 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-8679](../cve/CVE-2026-8679/README.md) | [audioigniter-playlist](audioigniter-playlist/) | 16 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-8682](../cve/CVE-2026-8682/README.md) | [wordpress-viewer-settings](wordpress-viewer-settings/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-86829](../cve/CVE-2026-86829/README.md) | [airflow-xcom-deserialization-guard](airflow-xcom-deserialization-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-86863](../cve/CVE-2026-86863/README.md) | [pgadmin-webserver-identity-header-guard](pgadmin-webserver-identity-header-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-8732](../cve/CVE-2026-8732/README.md) | [wp-maps-pro-temporary-access-guard](wp-maps-pro-temporary-access-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-8839](../cve/CVE-2026-8839/README.md) | [mappress-map-detail-read](mappress-map-detail-read/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-88711](../cve/CVE-2026-88711/README.md) | [asus-router-cross-site-command-injection-guard](asus-router-cross-site-command-injection-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-88771](../cve/CVE-2026-88771/README.md) | [netscaler-gateway-input-guard](netscaler-gateway-input-guard/) | 7 | 2 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-88772](../cve/CVE-2026-88772/README.md) | [netscaler-gateway-buffer-overflow-guard](netscaler-gateway-buffer-overflow-guard/) | 7 | 2 | passed | pending | both decisions | passed | unmeasured | blocked |
| [CVE-2026-88773](../cve/CVE-2026-88773/README.md) | [netscaler-http-framing-guard](netscaler-http-framing-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-88779](../cve/CVE-2026-88779/README.md) | [netscaler-gateway-denial-of-service-guard](netscaler-gateway-denial-of-service-guard/) | 5 | 1 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-88894](../cve/CVE-2026-88894/README.md) | [snipe-it-kit-checkout-pause](snipe-it-kit-checkout-pause/) | 11 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-88896](../cve/CVE-2026-88896/README.md) | [espocrm-image-import-pause](espocrm-image-import-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-89037](../cve/CVE-2026-89037/README.md) | [dolibarr-ticket-attachment-access-guard](dolibarr-ticket-attachment-access-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-89093](../cve/CVE-2026-89093/README.md) | [better-messages-real-ip](better-messages-real-ip/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-89248](../cve/CVE-2026-89248/README.md) | [avideo-webrtc-status-pause](avideo-webrtc-status-pause/) | 21 | 12 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-89280](../cve/CVE-2026-89280/README.md) | [dokan-customer-item-pause](dokan-customer-item-pause/) | 11 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-89295](../cve/CVE-2026-89295/README.md) | [mnestix-submodel-batch-pause](mnestix-submodel-batch-pause/) | 21 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-89419](../cve/CVE-2026-89419/README.md) | [ironic-node-update-pause](ironic-node-update-pause/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-9027](../cve/CVE-2026-9027/README.md) | [corvuspay-order-success](corvuspay-order-success/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-9028](../cve/CVE-2026-9028/README.md) | [corvuspay-order-cancellation](corvuspay-order-cancellation/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-90933](../cve/CVE-2026-90933/README.md) | [laradashboard-license-actions-pause](laradashboard-license-actions-pause/) | 29 | 14 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-90960](../cve/CVE-2026-90960/README.md) | [seraphinite-user-cache-access-pause](seraphinite-user-cache-access-pause/) | 12 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-90970](../cve/CVE-2026-90970/README.md) | [gitlab-ai-gateway-prompt-template-sandbox-escape-guard](gitlab-ai-gateway-prompt-template-sandbox-escape-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-91136](../cve/CVE-2026-91136/README.md) | [divi-plus-svg-animation](divi-plus-svg-animation/) | 8 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-91181](../cve/CVE-2026-91181/README.md) | [mattermost-retention-teams-pause](mattermost-retention-teams-pause/) | 15 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-91199](../cve/CVE-2026-91199/README.md) | [refly-scrape-pause](refly-scrape-pause/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-9180](../cve/CVE-2026-9180/README.md) | [motopress-booking-submissions](motopress-booking-submissions/) | 10 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-92174](../cve/CVE-2026-92174/README.md) | [siteorigin-widget-previews](siteorigin-widget-previews/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-92566](../cve/CVE-2026-92566/README.md) | [datagear-http-preview-pause](datagear-http-preview-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-92711](../cve/CVE-2026-92711/README.md) | [events-manager-media-guard](events-manager-media-guard/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-92738](../cve/CVE-2026-92738/README.md) | [vault-mfa-pending-login-guard](vault-mfa-pending-login-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-92783](../cve/CVE-2026-92783/README.md) | [yeti-relationship-removal-pause](yeti-relationship-removal-pause/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-93483](../cve/CVE-2026-93483/README.md) | [znuny-remote-user-pause](znuny-remote-user-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-93616](../cve/CVE-2026-93616/README.md) | [check-point-management-server-upload-path-guard](check-point-management-server-upload-path-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-93674](../cve/CVE-2026-93674/README.md) | [langflow-os-command-input-guard](langflow-os-command-input-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-93755](../cve/CVE-2026-93755/README.md) | [happyforms-proxy-addresses](happyforms-proxy-addresses/) | 9 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-93852](../cve/CVE-2026-93852/README.md) | [blazar-lease-list](blazar-lease-list/) | 14 | 7 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-93854](../cve/CVE-2026-93854/README.md) | [blazar-lease-changes](blazar-lease-changes/) | 18 | 8 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-93860](../cve/CVE-2026-93860/README.md) | [mistral-maintenance-pause](mistral-maintenance-pause/) | 13 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-93952](../cve/CVE-2026-93952/README.md) | [velocloud-orchestrator-internal-route-guard](velocloud-orchestrator-internal-route-guard/) | 3 | 1 | passed | both_decisions | both decisions | passed | listener | pending |
| [CVE-2026-94127](../cve/CVE-2026-94127/README.md) | [f5-big-ip-apm-oauth-access-guard](f5-big-ip-apm-oauth-access-guard/) | 7 | 2 | passed | both_decisions | both decisions | passed | unmeasured | pending |
| [CVE-2026-9440](../cve/CVE-2026-9440/README.md) | [edimax-br-6478ac-formaccept-command-guard](edimax-br-6478ac-formaccept-command-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-9441](../cve/CVE-2026-9441/README.md) | [edimax-br-6478ac-forminicbasic-command-guard](edimax-br-6478ac-forminicbasic-command-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-9514](../cve/CVE-2026-9514/README.md) | [totolink-ca750-poe-network-diagnostics-guard](totolink-ca750-poe-network-diagnostics-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-9515](../cve/CVE-2026-9515/README.md) | [totolink-ca750-poe-user-data-reset-guard](totolink-ca750-poe-user-data-reset-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-9531](../cve/CVE-2026-9531/README.md) | [totolink-ca750-poe-bootloader-upgrade-guard](totolink-ca750-poe-bootloader-upgrade-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-9532](../cve/CVE-2026-9532/README.md) | [totolink-ca750-poe-user-data-upload-guard](totolink-ca750-poe-user-data-upload-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-9533](../cve/CVE-2026-9533/README.md) | [totolink-ca750-poe-firmware-receive-guard](totolink-ca750-poe-firmware-receive-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-9534](../cve/CVE-2026-9534/README.md) | [totolink-ca750-poe-wps-configuration-guard](totolink-ca750-poe-wps-configuration-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-95615](../cve/CVE-2026-95615/README.md) | [zenitel-connect-audio-management-pause](zenitel-connect-audio-management-pause/) | 10 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-95643](../cve/CVE-2026-95643/README.md) | [ddi-central-telnet-ipv6-scope-injection-guard](ddi-central-telnet-ipv6-scope-injection-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-95645](../cve/CVE-2026-95645/README.md) | [ddi-agent-blocked-domain-command-injection-guard](ddi-agent-blocked-domain-command-injection-guard/) · [Review route samples](../docs/verification/request-compatibility.md#route-samples) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-95666](../cve/CVE-2026-95666/README.md) | [mattermost-bulk-reactions](mattermost-bulk-reactions/) | 10 | 4 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-95670](../cve/CVE-2026-95670/README.md) | [no-external-links-redirect](no-external-links-redirect/) | 11 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-95810](../cve/CVE-2026-95810/README.md) | [easy-form-message-guard](easy-form-message-guard/) | 9 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-95814](../cve/CVE-2026-95814/README.md) | [vaultwarden-cross-org-group-binding-guard](vaultwarden-cross-org-group-binding-guard/) | 7 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-9586](../cve/CVE-2026-9586/README.md) | [switchvox-sql-injection-guard](switchvox-sql-injection-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-96443](../cve/CVE-2026-96443/README.md) | [apache-doris-jdbc-url-rce-guard](apache-doris-jdbc-url-rce-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-96455](../cve/CVE-2026-96455/README.md) | [reachy-mini-unauth-app-install-rce-guard](reachy-mini-unauth-app-install-rce-guard/) | 7 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-96610](../cve/CVE-2026-96610/README.md) | [events-manager-collections-guard](events-manager-collections-guard/) | 15 | 9 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-96651](../cve/CVE-2026-96651/README.md) | [plex-media-server-url-parameter-traversal-guard](plex-media-server-url-parameter-traversal-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-96652](../cve/CVE-2026-96652/README.md) | [plex-token-ssrf-to-arbitrary-destinations-guard](plex-token-ssrf-to-arbitrary-destinations-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-96654](../cve/CVE-2026-96654/README.md) | [plex-plugin-search-url-guard](plex-plugin-search-url-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-96655](../cve/CVE-2026-96655/README.md) | [plex-timeline-request-guard](plex-timeline-request-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-96656](../cve/CVE-2026-96656/README.md) | [plex-transcoder-options-guard](plex-transcoder-options-guard/) | 6 | 2 | passed | both_decisions | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-9667](../cve/CVE-2026-9667/README.md) | [ibm-websphere-ssrf-guard](ibm-websphere-ssrf-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-9668](../cve/CVE-2026-9668/README.md) | [zte-scp-sql-injection-guard](zte-scp-sql-injection-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-96775](../cve/CVE-2026-96775/README.md) | [mlflow-dspy-pickle-deserialization-bypass-guard](mlflow-dspy-pickle-deserialization-bypass-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-97149](../cve/CVE-2026-97149/README.md) | [swift-copy-from-put](swift-copy-from-put/) | 8 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-97229](../cve/CVE-2026-97229/README.md) | [gitlab-ci-cd-regex-rule-guard](gitlab-ci-cd-regex-rule-guard/) | 2 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-97404](../cve/CVE-2026-97404/README.md) | [zaqar-url-signature](zaqar-url-signature/) | 7 | 3 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-97637](../cve/CVE-2026-97637/README.md) | [json-api-auth-cookie](json-api-auth-cookie/) | 12 | 6 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-9767](../cve/CVE-2026-9767/README.md) | [wordpress-school-management-erp-sql-injection-guard](wordpress-school-management-erp-sql-injection-guard/) | 3 | 0 | passed | continuations_only | continuations only | passed | listener | pending |
| [CVE-2026-9816](../cve/CVE-2026-9816/README.md) | [mattermost-board-membership-pause](mattermost-board-membership-pause/) | 20 | 10 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [CVE-2026-9852](../cve/CVE-2026-9852/README.md) | [hitachi-rtu500-file-upload-traversal-guard](hitachi-rtu500-file-upload-traversal-guard/) | 3 | 0 | passed | pending | continuations only | passed | listener | pending |
| [CVE-2026-9859](../cve/CVE-2026-9859/README.md) | **Do not deploy.** [mattermost-board-channelid-permission-bypass-guard](mattermost-board-channelid-permission-bypass-guard/) | 13 | 5 | passed | pending | unmeasured | unmeasured | unmeasured | pending |
| [GHSA-34m4-m9fh-gqp5](../cve/GHSA-34m4-m9fh-gqp5/README.md) | [ruby2shell-case-conversion-overflow-guard](ruby2shell-case-conversion-overflow-guard/) | 6 | 0 | passed | pending | continuations only | passed | listener | blocked |

var csrftoken = $('meta[name=csrf-token]').attr('content');

$.ajaxSetup({
    beforeSend: function(xhr, settings) {
        if (!/^(GET|HEAD|OPTIONS|TRACE)$/i.test(settings.type) && !this.crossDomain) {
            xhr.setRequestHeader("X-CSRFToken", csrftoken);
        }
    }
});

function getContrastedColor(str){
    rgb = str.match(/^rgb\((\d+),\s*(\d+),\s*(\d+)\)$/);
    var yiq = ((rgb[1]*299)+(rgb[2]*587)+(rgb[3]*114))/1000;
    return (yiq >= 128) ? '#000' : '#fff';
  }

  $(document).ready(function () {
    function setTagsColor() {
        $(".label-tag").each(function(i) {
            var fontColor = getContrastedColor($(this).css("background-color"));
            $(this).css('color', fontColor);
        });
    }
    $('.sidebar-menu').tree();
    function projectCardBodyHeight($body) {
      var $inner = $body.find('.opencve-project-card-body-inner');
      if ($inner.length) {
        return $inner[0].scrollHeight;
      }
      return $body[0] ? $body[0].scrollHeight : 0;
    }

    function toggleProjectCard($header) {
      var $card = $header.closest('.opencve-project-card');
      var $body = $card.find('.opencve-project-card-body');
      var expanded = !$card.hasClass('is-expanded');
      var reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

      if (expanded) {
        $card.addClass('is-expanded');
        if (reduceMotion) {
          $body.css('max-height', 'none');
        } else {
          $body.css('max-height', projectCardBodyHeight($body) + 'px');
        }
      } else if (reduceMotion) {
        $card.removeClass('is-expanded');
        $body.css('max-height', '0');
      } else {
        $body.css('max-height', projectCardBodyHeight($body) + 'px');
        void $body[0].offsetHeight;
        $card.removeClass('is-expanded');
        $body.css('max-height', '0');
      }

      $header.toggleClass('collapsed', !expanded).attr('aria-expanded', expanded);
    }

    var PROJECTS_VIEW_STORAGE_KEY = 'opencve-projects-list-view';

    function setProjectsListView(view) {
      var $list = $('#projects-list');
      if (!$list.length) {
        return;
      }

      view = view === 'list' ? 'list' : 'grid';
      $list.removeClass('opencve-project-list--grid opencve-project-list--list')
        .addClass('opencve-project-list--' + view);

      $('.opencve-project-view-toggle .opencve-project-view-btn').each(function () {
        var $btn = $(this);
        var active = $btn.data('view') === view;
        $btn.toggleClass('active', active).attr('aria-pressed', active);
      });

      $list.find('.opencve-project-card:not(.opencve-project-card-new)').each(function () {
        var $card = $(this);
        var $header = $card.find('.opencve-project-card-header');
        var $body = $card.find('.opencve-project-card-body');
        if (view === 'grid') {
          $card.addClass('is-expanded');
          $body.css('max-height', 'none');
          $header.removeClass('collapsed pointer')
            .removeAttr('role tabindex aria-expanded aria-controls');
        } else {
          $card.removeClass('is-expanded');
          $body.css('max-height', '0');
          $header.addClass('collapsed pointer').attr({
            role: 'button',
            tabindex: '0',
            'aria-expanded': 'false',
            'aria-controls': $body.attr('id')
          });
        }
      });

      try {
        localStorage.setItem(PROJECTS_VIEW_STORAGE_KEY, view);
      } catch (storageError) {
        /* ignore */
      }
    }

    $(document).on('click', '.opencve-project-view-toggle .opencve-project-view-btn', function () {
      setProjectsListView($(this).data('view'));
    });

    $('#projects-list').on('transitionend', '.opencve-project-card-body', function (e) {
      if (e.originalEvent && e.originalEvent.propertyName !== 'max-height') {
        return;
      }
      var $body = $(this);
      var $card = $body.closest('.opencve-project-card');
      if ($card.hasClass('is-expanded')) {
        $body.css('max-height', 'none');
      } else {
        $body.css('max-height', '0');
      }
    });

    $('#projects-list').on('click', '.opencve-project-card-header', function (e) {
      if ($('#projects-list').hasClass('opencve-project-list--grid')) {
        return;
      }
      if ($(e.target).closest('.opencve-project-card-actions').length) {
        return;
      }
      e.preventDefault();
      toggleProjectCard($(this));
    });

    $('#projects-list').on('keydown', '.opencve-project-card-header', function (e) {
      if ($('#projects-list').hasClass('opencve-project-list--grid')) {
        return;
      }
      if (e.key !== 'Enter' && e.key !== ' ') {
        return;
      }
      if ($(e.target).closest('.opencve-project-card-actions').length) {
        return;
      }
      e.preventDefault();
      toggleProjectCard($(this));
    });

    $('#projects-list').on('click', '.opencve-project-card-open', function (e) {
      e.stopPropagation();
    });

    $('#projects-list').on('click', '.opencve-project-card-menu .dropdown-menu a', function (e) {
      e.stopPropagation();
    });

    $('#projects-list').on('show.bs.dropdown', '.opencve-project-card-menu', function () {
      $(this).closest('.opencve-project-card').addClass('is-menu-open');
    });

    $('#projects-list').on('hide.bs.dropdown', '.opencve-project-card-menu', function () {
      $(this).closest('.opencve-project-card').removeClass('is-menu-open');
    });

    if ($('#projects-list').length) {
      var projectsListView = 'grid';
      try {
        var storedProjectsView = localStorage.getItem(PROJECTS_VIEW_STORAGE_KEY);
        if (storedProjectsView === 'list' || storedProjectsView === 'grid') {
          projectsListView = storedProjectsView;
        }
      } catch (storageReadError) {
        /* ignore */
      }
      setProjectsListView(projectsListView);
    }

    function orgCardBodyHeight($body) {
      var $inner = $body.find('.opencve-org-card-body-inner');
      if ($inner.length) {
        return $inner[0].scrollHeight;
      }
      return $body[0] ? $body[0].scrollHeight : 0;
    }

    function toggleOrgCard($header) {
      var $card = $header.closest('.opencve-org-card');
      var $body = $card.find('.opencve-org-card-body');
      if (!$body.length) {
        return;
      }
      var expanded = !$card.hasClass('is-expanded');
      var reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

      if (expanded) {
        $card.addClass('is-expanded');
        if (reduceMotion) {
          $body.css('max-height', 'none');
        } else {
          $body.css('max-height', '0');
          var orgExpandHeight = orgCardBodyHeight($body);
          void $body[0].offsetHeight;
          $body.css('max-height', orgExpandHeight + 'px');
        }
      } else if (reduceMotion) {
        $card.removeClass('is-expanded');
        $body.css('max-height', '0');
      } else {
        $body.css('max-height', orgCardBodyHeight($body) + 'px');
        void $body[0].offsetHeight;
        $card.removeClass('is-expanded');
        $body.css('max-height', '0');
      }

      $header.toggleClass('collapsed', !expanded).attr('aria-expanded', expanded);
    }

    $('#organizations-list').on('transitionend', '.opencve-org-card-body', function (e) {
      if (e.originalEvent && e.originalEvent.propertyName !== 'max-height') {
        return;
      }
      var $body = $(this);
      var $card = $body.closest('.opencve-org-card');
      if ($card.hasClass('is-expanded')) {
        $body.css('max-height', 'none');
      } else {
        $body.css('max-height', '0');
      }
    });

    $('#organizations-list').on('click', '.opencve-org-card-header.pointer', function (e) {
      if ($(e.target).closest('.opencve-org-card-actions').length) {
        return;
      }
      e.preventDefault();
      toggleOrgCard($(this));
    });

    $('#organizations-list').on('keydown', '.opencve-org-card-header.pointer', function (e) {
      if (e.key !== 'Enter' && e.key !== ' ') {
        return;
      }
      if ($(e.target).closest('.opencve-org-card-actions').length) {
        return;
      }
      e.preventDefault();
      toggleOrgCard($(this));
    });

    $('#organizations-list').on('click', '.opencve-org-card-manage, .opencve-org-accept-invite', function (e) {
      e.stopPropagation();
    });

    $('#organizations-list').on('click', '.opencve-org-card-menu .dropdown-menu a', function (e) {
      e.stopPropagation();
    });

    $('#organizations-list').on('show.bs.dropdown', '.opencve-org-card-menu', function () {
      $(this).closest('.opencve-org-card').addClass('is-menu-open');
    });

    $('#organizations-list').on('hide.bs.dropdown', '.opencve-org-card-menu', function () {
      $(this).closest('.opencve-org-card').removeClass('is-menu-open');
    });

    $('[data-toggle="popover"]').popover();
    $('[data-toggle="tooltip"]').tooltip();
    $('.codejson').rainbowJSON({
        maxElements: 0,
        maxDepth: 0,
        json: null,
        bgColor: '#F5FAFF'
    });
    $('.config-toggle').click(function(){
      var conf = $(this).attr("id");
      $("#" + conf + "-table").toggle();
      if ( $("#" + conf + "-table").is(":hidden") ) {
        $(this).text("[+]");
      } else {
        $(this).text("[-]");
      }
    });
    $('#config-all-toggle').click(function(){
      $('.table-configuration').toggle();
    });
    $('#genNew').click(function() {
        var color = '#' + Math.floor(Math.random()*16777215).toString(16);
        $('.preview-tag').css('background-color', color);
        $(".colorpicker").spectrum("set", color);
        setTagsColor();
        return false;
    });
    $(".colorpicker").spectrum({
        preferredFormat: "hex",
        showPalette: true,
        togglePaletteMoreText: 'more',
        togglePaletteLessText: 'less',
        palette: [
            ["#000","#444","#666","#999","#ccc","#eee","#f3f3f3","#fff"],
            ["#f00","#f90","#ff0","#0f0","#0ff","#00f","#90f","#f0f"],
            ["#f4cccc","#fce5cd","#fff2cc","#d9ead3","#d0e0e3","#cfe2f3","#d9d2e9","#ead1dc"],
            ["#ea9999","#f9cb9c","#ffe599","#b6d7a8","#a2c4c9","#9fc5e8","#b4a7d6","#d5a6bd"],
            ["#e06666","#f6b26b","#ffd966","#93c47d","#76a5af","#6fa8dc","#8e7cc3","#c27ba0"],
            ["#c00","#e69138","#f1c232","#6aa84f","#45818e","#3d85c6","#674ea7","#a64d79"],
            ["#900","#b45f06","#bf9000","#38761d","#134f5c","#0b5394","#351c75","#741b47"],
            ["#600","#783f04","#7f6000","#274e13","#0c343d","#073763","#20124d","#4c1130"]
        ]
    });
    $(".colorpicker").on('move.spectrum', function(e, tinycolor) {
        $('.preview-tag').css('background-color', tinycolor.toHexString());
        setTagsColor();
    });
    setTagsColor();
    $('.select2').select2({allowClear: true});
    $('#select2-tags').val($('.select2').data("values")).trigger('change');
    $('.select2-assignee').select2({
      allowClear: true,
      placeholder: 'All assignees',
      width: '100%',
    });
    $('.select2-status').select2({
      allowClear: true,
      placeholder: 'All statuses',
      width: '100%',
    });
    $('.select2-view').select2({
      allowClear: true,
      placeholder: 'Select a view',
      width: '100%',
    });
    $('.select2-member-role').select2({allowClear: false});
    $('.select2-new-member-role').select2({
        allowClear: false,
        minimumResultsForSearch: Infinity,
        placeholder: 'Select a role...',
        width: '100%',
    });
    $('.select2-new-member-user').select2({
        allowClear: false,
        placeholder: 'Select a member...',
        width: '100%',
    });
    $('.select2-auditlog-users').select2({
      allowClear: true,
      placeholder: 'All users',
    });
    $('.select2-auditlog-resource').select2({
      allowClear: true,
      placeholder: 'All resources',
    });
    $('.select2-auditlog-action').select2({
      allowClear: true,
      placeholder: 'All actions',
    });
    $('.select2-timezone').select2({
      allowClear: true,
      placeholder: 'Select a timezone',
    });
  // Handle clear event to ensure it works correctly with empty value
  $('#id_assignee').on('select2:clear', function() {
      $(this).val('').trigger('change');
  });

    var vulnFilterSelect2ResizeTimer;
    function syncVulnFilterSelect2Width() {
      $('.opencve-project-vuln-filter-form select').each(function() {
        var $select = $(this);
        var select2 = $select.data('select2');
        if (select2 && select2.$container) {
          select2.$container.css('width', '100%');
        }
      });
    }
    $(window).on('resize', function() {
      clearTimeout(vulnFilterSelect2ResizeTimer);
      vulnFilterSelect2ResizeTimer = setTimeout(syncVulnFilterSelect2Width, 100);
    });

    $('.load-more').click(function() {
        var button = $(this);
        if (button.prop('disabled')) {
            return;
        }

        var target = $(button.data('target'));
        var requestData = {
            search: button.data('search') || '',
            vendor: button.data('vendor') || '',
            after: button.data('after') || '',
            after_id: button.data('after-id') || ''
        };
        var originalText = button.text();

        button.prop('disabled', true).text('Loading...');

        $.ajax({
            url: button.data('url'),
            data: requestData,
            dataType: 'json',
            type: 'GET',
            success: function(data) {
                target.append(data.html);

                if (data.has_next) {
                    button.data('after', data.after);
                    button.data('after-id', data.after_id);
                    button.prop('disabled', false).text(originalText);
                } else {
                    button.hide();
                }
            },
            error: function() {
                button.prop('disabled', false).text(originalText);
                alert('Unable to load more items. Please try again.');
            }
        });
    });

    // Sidebar organization switcher (custom dropdown)
    function closeSidebarOrgPickers() {
        $('.sidebar-org-picker.is-open').each(function() {
            $(this).removeClass('is-open')
                .find('.sidebar-org-picker__trigger').attr('aria-expanded', 'false');
            $(this).find('.sidebar-org-picker__menu').attr('hidden', true);
        });
    }

    $(document).on('click', function() {
        closeSidebarOrgPickers();
    });

    $(document).on('click', '.sidebar-org-picker', function(e) {
        e.stopPropagation();
    });

    $(document).on('click', '.sidebar-org-picker__trigger', function(e) {
        e.stopPropagation();
        var $picker = $(this).closest('.sidebar-org-picker');
        var willOpen = !$picker.hasClass('is-open');
        closeSidebarOrgPickers();
        if (willOpen) {
            $picker.addClass('is-open');
            $(this).attr('aria-expanded', 'true');
            $picker.find('.sidebar-org-picker__menu').removeAttr('hidden');
        }
    });

    $(document).on('click', '.sidebar-org-picker__option', function(e) {
        e.stopPropagation();
        var organization = $(this).data('organization');
        if ($(this).hasClass('sidebar-org-picker__option--selected')) {
            closeSidebarOrgPickers();
            return;
        }
        $.ajax({
            url: CHANGE_ORGANIZATION_URL,
            data: { "organization": organization },
            dataType: 'json',
            type: 'POST',
            success: function(data) {
                if (data.status == 'ok') {
                    document.location.href = '/';
                }
            }
        });
    });

    $(document).on('keydown', '.sidebar-org-picker__trigger', function(e) {
        if (e.key === 'Escape') {
            closeSidebarOrgPickers();
        }
    });

    // Organization member role update (edit organization page)
    $(document).on('change', '#table-members .member-role-select', function() {
        var select = $(this);
        var url = select.data('update-role-url');
        var role = select.val();
        var previousRole = select.data('previous-role');
        if (previousRole === role) return;
        select.data('previous-role', role);
        $.ajax({
            url: url,
            data: { role: role },
            dataType: 'json',
            type: 'POST',
            success: function(data) {
                if (data.status === 'ok') {
                    var msg = data.message || 'Role has been updated successfully.';
                    var alertHtml = '<div class="alert alert-success alert-dismissible fade in">' +
                        '<button aria-label="Close" data-dismiss="alert" class="close" type="button"><span aria-hidden="true">×</span></button>' +
                        '<p>' + msg + '</p></div>';
                    $('#organization-ajax-messages').prepend(alertHtml);
                }
            },
            error: function(xhr) {
                var msg = 'An error occurred while updating the role.';
                if (xhr.responseJSON && xhr.responseJSON.message) {
                    msg = xhr.responseJSON.message;
                }
                var alertHtml = '<div class="alert alert-error alert-dismissible fade in">' +
                    '<button aria-label="Close" data-dismiss="alert" class="close" type="button"><span aria-hidden="true">×</span></button>' +
                    '<p>' + msg + '</p></div>';
                $('#organization-ajax-messages').prepend(alertHtml);
                select.val(previousRole).data('previous-role', previousRole);
            }
        });
    });
    $('#table-members .member-role-select').each(function() {
        $(this).data('previous-role', $(this).val());
    });

    $('.select2-project-role').select2({
        allowClear: false,
        minimumResultsForSearch: Infinity,
        width: '160px',
    });

    $(document).on('change', '#table-project-members .project-role-select', function() {
        var select = $(this);
        var url = select.data('update-role-url');
        var role = select.val();
        var previousRole = select.data('previous-role');
        if (previousRole === role) return;
        select.data('previous-role', role);
        $.ajax({
            url: url,
            data: { role: role },
            dataType: 'json',
            type: 'POST',
            success: function(data) {
                if (data.status === 'ok') {
                    var msg = data.message || 'Project role has been updated successfully.';
                    var alertHtml = '<div class="alert alert-success alert-dismissible fade in">' +
                        '<button aria-label="Close" data-dismiss="alert" class="close" type="button"><span aria-hidden="true">×</span></button>' +
                        '<p>' + msg + '</p></div>';
                    $('#project-ajax-messages').prepend(alertHtml);
                } else {
                    select.val(previousRole).data('previous-role', previousRole);
                }
            },
            error: function(xhr) {
                var msg = 'An error occurred while updating the role.';
                if (xhr.responseJSON && xhr.responseJSON.message) {
                    msg = xhr.responseJSON.message;
                }
                var alertHtml = '<div class="alert alert-error alert-dismissible fade in">' +
                    '<button aria-label="Close" data-dismiss="alert" class="close" type="button"><span aria-hidden="true">×</span></button>' +
                    '<p>' + msg + '</p></div>';
                $('#project-ajax-messages').prepend(alertHtml);
                select.val(previousRole).data('previous-role', previousRole);
            }
        });
    });
    $('#table-project-members .project-role-select').each(function() {
        $(this).data('previous-role', $(this).val());
    });

    // Fill the query input before opening the Save view modal in CVEs page
    $("#save-view-button").click(function(e) {
      e.preventDefault();
      const filter = $("#id_q").val();
      $("#id_query").val(filter);
      $('#modal-save-view').modal('show');
    });

    $('.opencve-cve-list-sidebar').on('click', '.opencve-cve-sidebar-show-more', function (e) {
      e.preventDefault();
      var $panel = $(this).closest('.opencve-cve-sidebar-list-panel, .tab-pane');
      $panel.find('.opencve-cve-sidebar-extra').removeClass('is-hidden');
      $(this).remove();
    });

    $('.opencve-cve-list-sidebar').on('click', '.opencve-cve-sidebar-views-menu .dropdown-menu a', function (e) {
      e.stopPropagation();
    });

    // Subscriptions handler
    $('.subscribe').click(function() {
        var button = $(this)

        var action = $(button).attr('id').split('_')[0];
        var obj_type = $(button).attr('id').split('_')[1];
        var obj_id = $(button).attr('id').split('_')[2];
        var project_id = $(button).attr('id').split('_')[3];

        $.ajax({
            url: SUBSCRIBE_URL,
            data: { 'action': action, 'obj_type': obj_type, "obj_id": obj_id, "project_id": project_id },
            dataType: 'json',
            type: 'POST',
            success: function(data) {
                if ( data.status == 'ok' ) {
                    $(button).toggleClass('btn-default btn-danger');

                    if ( $(button).text().trim() == 'Subscribe' ) {
                        $(button).html('<i class="fa fa-bell-o"></i> Unsubscribe');
                        $(button).attr("id", $(button).attr('id').replace('subscribe', 'unsubscribe'));
                    } else {
                        $(button).html('<i class="fa fa-bell-o"></i> Subscribe');
                        $(button).attr("id", $(button).attr('id').replace('unsubscribe', 'subscribe'));
                    }
                }
            }
        });
    });


    $('.cvss-radar').each(function () {
        const canvasElement = $(this);
        let radarChartInstance = null;

        const createRadarChart = () => {
            const context = canvasElement[0].getContext("2d");
            radarChartInstance = new Chart(context, {
                type: 'radar',
                data: canvasElement.data("chart"),
                options: {
                    plugins: {
                        legend: {
                            display: false
                        },
                        tooltip: {
                            enabled: false
                        }
                    },
                    layout: {
                        padding: {
                            top: 0,
                            bottom: 0
                        }
                    },
                    scales: {
                        r: {
                            suggestedMin: -1,
                            suggestedMax: 2,
                            ticks: {
                                display: false
                            },
                            pointLabels: {
                                padding: 10
                            }
                        }
                    },
                    animation: {
                        duration: 0
                    },
                    responsive: true,
                    maintainAspectRatio: false
                }
            });
        };

        // Initial rendering
        createRadarChart();

        // Recreate the graph when tab is changed
        $('a[data-toggle="tab"]').on('shown.bs.tab', (event) => {
            if (canvasElement.is(':visible')) {
                if (radarChartInstance) {
                    radarChartInstance.destroy();
                }
                createRadarChart();
            }
        });
    });

  // Yearly CVEs count (bar)
  if (typeof STATISTICS_CVES_YEARLY_COUNTS !== 'undefined') {
    const ctx_cves_yearly_counts = document.getElementById('statistics_cves_yearly_counts');
    new Chart(ctx_cves_yearly_counts, {
      type: 'bar',
      data: {
        labels: Object.keys(STATISTICS_CVES_YEARLY_COUNTS),
        datasets: [{
          label: 'Total CVEs',
          data: Object.values(STATISTICS_CVES_YEARLY_COUNTS),
          borderWidth: 1,
          borderColor: '#090031',
          backgroundColor: '#382ca3',
        }]
      },
      options: {
        plugins: {
          title: {
            display: true,
            text: 'Yearly CVEs Count'
          },
          legend: {
            display: false
          },
        },
        scales: {
          y: {
            beginAtZero: true
          }
        }
      }
    });

    // Cumulative CVEs count (line)
    const ctx_cves_cumulative_counts = document.getElementById('statistics_cves_cumulative_counts').getContext('2d');

    var gradient = ctx_cves_cumulative_counts.createLinearGradient(0, 0, 0, 300);
    gradient.addColorStop(0, 'rgb(5, 3, 45)');
    gradient.addColorStop(1, 'rgba(56, 44, 163, 0.7)');

    new Chart(ctx_cves_cumulative_counts, {
      type: 'line',
      data: {
        labels: Object.keys(STATISTICS_CVES_CUMULATIVE_COUNTS),
        datasets: [{
          label: 'Total CVEs',
          data: Object.values(STATISTICS_CVES_CUMULATIVE_COUNTS),
          borderWidth: 1,
          backgroundColor: gradient,
          fill: true,
        }]
      },
      options: {
        plugins: {
          title: {
            display: true,
            text: 'Cumulative CVEs Count'
          },
          legend: {
            display: false
          },
        },
      }
    });

    // CVSS scores
    const cvssCharts = {
      "cvssV4_0": {
        "rounded": null,
        "categorized": null
      },
      "cvssV3_1": {
        "rounded": null,
        "categorized": null
      },
      "cvssV3_0": {
        "rounded": null,
        "categorized": null
      },
      "cvssV2_0": {
        "rounded": null,
        "categorized": null
      }
    }

    for (metric of Object.keys(cvssCharts)) {

      // CVSS rounded scores (bar)
      let roundedChart = new Chart(document.getElementById('cvss_rounded_scores_' + metric), {
        type: 'bar',
        data: {
          labels: Object.keys(STATISTICS_CVSS_ROUNDED_SCORES[metric]),
          datasets: [{
            label: 'Total CVEs',
            data: Object.values(STATISTICS_CVSS_ROUNDED_SCORES[metric]),
            backgroundColor: [
              'rgb(16, 202, 249)', // 0 (low)
              'rgb(16, 202, 249)', // 1 (low)
              'rgb(16, 202, 249)', // 2 (low)
              'rgb(16, 202, 249)', // 3 (low)
              'rgb(56, 117, 203)', // 4 (medium)
              'rgb(56, 117, 203)', // 5 (medium)
              'rgb(56, 117, 203)', // 6 (medium)
              'rgb(50, 39, 151)', // 7 (hard)
              'rgb(50, 39, 151)', // 8 (hard)
              'rgb(5, 3, 45)', // 9 (critical)
              'rgb(5, 3, 45)' // 10 (critical)
            ],
            borderWidth: 1,
          }]
        },
        options: {
          plugins: {
            legend: {
              display: false
            },
          },
          scales: {
            y: {
              beginAtZero: true
            }
          }
        }
      });
      cvssCharts[metric]["rounded"] = roundedChart;

      // CVSS categorized scores (pie)
      let categorizedChart = new Chart(document.getElementById('cvss_categorized_scores_' + metric), {
        type: 'doughnut',
        data: {
          labels: Object.keys(STATISTICS_CVSS_CATEGORIZED_SCORES[metric]),
          datasets: [{
            data: Object.values(STATISTICS_CVSS_CATEGORIZED_SCORES[metric]),
            backgroundColor: [
              'rgb(16, 202, 249)',
              'rgb(50, 39, 151)',
              'rgb(56, 117, 203)',
              'rgb(5, 3, 45)',
            ],
            hoverOffset: 4
          }]
        },
        options: {
          plugins: {
            legend: {
              display: true,
              position: 'bottom'
            },
          },
        }
      });
      cvssCharts[metric]["categorized"] = categorizedChart;
    }

    // Reload the chart when switching tab
    $('a[data-toggle="tab"]').on('shown.bs.tab', (event) => {
      function resize_chart(version) {
        cvssCharts[version]["rounded"].options.animation = false;
        cvssCharts[version]["categorized"].options.animation = false;
        cvssCharts[version]["rounded"].resize()
        cvssCharts[version]["categorized"].resize()
      }

      const target = $(event.target).attr('href');
      if (['#4_0', '#3_0', '#3_1', '#2_0'].indexOf(target) >= 0) {
        resize_chart('cvssV' + target.substring(1));
      }
    });

    // CVSS Distribution
    const ctx_cvss_distribution = document.getElementById('cvss_distribution');
    const colors = {
      "cvssV2_0": {
        backgroundColor: 'rgba(16, 202, 249, 0.5)',
        borderColor: 'rgb(16, 202, 249)'
      },
      "cvssV3_0": {
        backgroundColor: 'rgba(56, 117, 203, 0.8)',
        borderColor: 'rgb(56, 117, 203)'
      },
      "cvssV3_1": {
        backgroundColor: 'rgba(50, 39, 151, 0.7)',
        borderColor: 'rgb(50, 39, 151)'
      },
      "cvssV4_0": {
        backgroundColor: 'rgba(5, 3, 45, 0.8)',
        borderColor: 'rgb(5, 3, 45)'
      }
    };

    const scatterData = Object.keys(STATISTICS_CVSS_ROUNDED_SCORES).map(version => {
      return {
        label: version.replace('_', '.').toUpperCase(),
        data: Object.entries(STATISTICS_CVSS_ROUNDED_SCORES[version]).map(([x, y]) => ({
          x: parseInt(x),
          y
        })),
        backgroundColor: colors[version].backgroundColor,
        borderColor: colors[version].borderColor
      };
    });

    new Chart(ctx_cvss_distribution, {
      type: 'scatter',
      data: {
        datasets: scatterData,
      },
      options: {
        pointRadius: 4,
        plugins: {
          tooltip: {
            callbacks: {
              label: function(context) {
                return `Score: ${context.raw.x}, CVEs: ${context.raw.y}`;
              }
            }
          }
        },
        scales: {
          x: {
            type: 'linear',
            position: 'bottom',
            title: {
              display: true,
              text: 'CVSS Score'
            },
            ticks: {
              stepSize: 1
            }
          },
          y: {
            title: {
              display: true,
              text: 'Number of CVEs'
            }
          }
        },
        responsive: true
      }
    });

    // Top vendors (horizontal bar)
    const sortedVendors = Object.fromEntries(
      Object.entries(STATISTICS_CVES_TOP_VENDORS).sort(([, a], [, b]) => b - a)
    );
    const ctx_cves_top_vendors = document.getElementById('cves_top_vendors');
    new Chart(ctx_cves_top_vendors, {
      type: 'bar',
      data: {
        labels: Object.keys(sortedVendors),
        datasets: [{
          label: 'Total CVEs',
          data: Object.values(sortedVendors),
          borderWidth: 1,
          borderColor: '#090031',
          backgroundColor: '#382ca3',
        }]
      },
      options: {
        indexAxis: 'y',
        plugins: {
          legend: {
            display: false
          },
        },
        scales: {
          y: {
            beginAtZero: true
          }
        }
      }
    });

    // Top products (horizontal bar)
    const sortedProducts = Object.fromEntries(
      Object.entries(STATISTICS_CVES_TOP_PRODUCTS).sort(([, a], [, b]) => b - a)
    );
    const ctx_cves_top_products = document.getElementById('cves_top_products');
    new Chart(ctx_cves_top_products, {
      type: 'bar',
      data: {
        labels: Object.keys(sortedProducts),
        datasets: [{
          label: 'Total CVEs',
          data: Object.values(sortedProducts),
          borderWidth: 1,
          borderColor: '#090031',
          backgroundColor: '#382ca3',
        }]
      },
      options: {
        indexAxis: 'y',
        plugins: {
          legend: {
            display: false
          },
        },
        scales: {
          y: {
            beginAtZero: true
          }
        }
      }
    });
  }


  function sanitizeText(text) {
      const div = document.createElement('div');
      div.appendChild(document.createTextNode(text));
      return div.innerHTML;
  }

  function generateUUID() {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
        const r = Math.random() * 16 | 0;
        const v = c === 'x' ? r : (r & 0x3 | 0x8);
        return v.toString(16);
      });
  }


  /*
   Homepage Grid
  */
  const gridStackElement = document.querySelector('.grid-stack');

  if (gridStackElement) {
    let currentDashboardId = null;
    let defaultDashboardId = null;
    let dashboardsList = [];

    const dashboardsDataEl = document.getElementById('dashboards-data');
    if (dashboardsDataEl) {
      try {
        const data = JSON.parse(dashboardsDataEl.textContent);
        dashboardsList = data.dashboards || [];
        defaultDashboardId = data.default_dashboard_id || (dashboardsList[0] && dashboardsList[0].id) || null;
        currentDashboardId = defaultDashboardId;
      } catch (e) {
        console.warn('Could not parse dashboards data', e);
      }
    }

    const grid = GridStack.init({
      handle: '.drag-widget',
      float: false,
      animate: true,
      cellHeight: 100,
    });

    const WIDGET_DRAG_GRIP_HTML =
      '<svg class="opencve-widget-drag-grip" width="8" height="12" viewBox="0 0 8 12" aria-hidden="true" focusable="false">' +
      '<circle fill="currentColor" cx="2" cy="2" r="1.25"></circle>' +
      '<circle fill="currentColor" cx="2" cy="6" r="1.25"></circle>' +
      '<circle fill="currentColor" cx="2" cy="10" r="1.25"></circle>' +
      '<circle fill="currentColor" cx="6" cy="2" r="1.25"></circle>' +
      '<circle fill="currentColor" cx="6" cy="6" r="1.25"></circle>' +
      '<circle fill="currentColor" cx="6" cy="10" r="1.25"></circle>' +
      '</svg>';

    const DASHBOARD_TAB_CHEVRON_HTML =
      '<svg class="opencve-dashboard-tab-chevron-icon" width="12" height="8" viewBox="0 0 12 8" aria-hidden="true" focusable="false">' +
      '<path d="M1 1.5 6 6.5 11 1.5" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"></path>' +
      '</svg>';

    function renderDashboardTabs() {
      const $container = $('#dashboard-tabs-container');
      if (!$container.length || dashboardsList.length === 0) return;

      // Build tabs using DOM/jQuery APIs to avoid interpreting tainted text as HTML
      $container.empty();

      const $bar = $('<div>', { class: 'opencve-dashboard-tabs-bar' });

      const $ul = $('<ul>', {
        class: 'nav nav-tabs',
        id: 'dashboards-tabs-list'
      });

      dashboardsList.forEach(function (d) {
        const isActive = d.id === currentDashboardId;
        const isDefault = d.is_default;

        const $li = $('<li>', {
          class: 'dashboard-tab' + (isActive ? ' active' : '')
        }).attr({
          'data-dashboard-id': d.id,
          'data-is-default': isDefault
        });

        const $innerSpan = $('<span>', {
          class: 'dashboard-tab-inner'
        });

        const $tabLink = $('<a>', {
          href: '#',
          class: 'tab-switch'
        });

        $tabLink.text(d.name);
        if (isDefault) {
          $tabLink.append(' ').append($('<i>', {
            class: 'fa fa-star dashboard-tab-default-icon',
            title: 'Default'
          }));
        }

        const $dropdownSpan = $('<span>', {
          class: 'dropdown dashboard-tab-dropdown'
        });

        const $chevronLink = $('<a>', {
          href: '#',
          class: 'tab-chevron dropdown-toggle'
        }).attr({
          'data-toggle': 'dropdown'
        });
        $chevronLink.html(DASHBOARD_TAB_CHEVRON_HTML);
        $chevronLink.attr('aria-label', 'Dashboard menu');

        function appendDashboardTabMenuItem($menu, linkClass, iconClass, label) {
          $menu.append(
            $('<li>').append(
              $('<a>', { href: '#', class: linkClass }).append(
                $('<i>', { class: 'fa ' + iconClass, 'aria-hidden': 'true' }),
                document.createTextNode(' ' + label)
              )
            )
          );
        }

        const $dropdownMenu = $('<ul>', {
          class: 'dropdown-menu dropdown-menu-right opencve-project-card-dropdown opencve-dashboard-tab-dropdown'
        });
        appendDashboardTabMenuItem($dropdownMenu, 'dashboard-add-widget', 'fa-plus', 'Add widget');
        $dropdownMenu.append($('<li>', { role: 'separator', class: 'divider' }));
        appendDashboardTabMenuItem($dropdownMenu, 'dashboard-rename', 'fa-pencil', 'Rename');
        if (!isDefault) {
          appendDashboardTabMenuItem($dropdownMenu, 'dashboard-set-default', 'fa-star', 'Set as default');
        }
        if (dashboardsList.length > 1) {
          $dropdownMenu.append($('<li>', { role: 'separator', class: 'divider' }));
          appendDashboardTabMenuItem($dropdownMenu, 'js-dashboard-remove-tab', 'fa-trash', 'Delete dashboard');
        }

        $dropdownSpan.append($chevronLink).append($dropdownMenu);
        $innerSpan.append($tabLink).append($dropdownSpan);
        $li.append($innerSpan);
        $ul.append($li);
      });

      const $actions = $('<div>', { class: 'opencve-dashboard-tabs-actions' });
      const $addLink = $('<a>', {
        href: '#',
        id: 'dashboard-add-tab',
        class: 'btn btn-primary btn-primary-outline btn-sm opencve-dashboard-add-tab',
      });
      $addLink.append($('<i>', { class: 'fa fa-plus' })).append(' New dashboard');
      $actions.append($addLink);

      $bar.append($ul).append($actions);
      $container.append($bar);
    }

    function showDashboardError(message) {
      var msg = message || 'An error occurred.';
      var $err = $('#dashboard-ajax-error');
      var $msg = $('#dashboard-ajax-error-message');
      if ($err.length && $msg.length) {
        $msg.text(msg);
        $err.show();
      } else {
        alert(msg);
      }
    }

    $(".add-widget").on("click", function () {
      let widgetType = $(this).data("type");
      const content = '<p class="center"><button class="btn btn-default center configure-widget">Configure the widget</button></p>';

      // Find the lowest position
      let maxY = 0;
      grid.engine.nodes.forEach(node => {
        maxY = Math.max(maxY, node.y + node.h);
      });

      const widget = {
          x: 0,
          y: maxY,
          w: 6,
          h: 5,
          id: generateUUID(),
          content: content,
        };

        const element = document.createElement('div');
        element.dataset.type = widgetType;
        element.innerHTML = `
          <div class="grid-stack-item-content box box-primary">
            <div class="box-header opencve-widget-header">
                <div class="opencve-widget-header-actions opencve-widget-header-actions-left">
                    <span class="btn btn-box-tool drag-widget opencve-widget-drag-handle" role="button" tabindex="-1" title="Drag to move" aria-label="Drag to move">${WIDGET_DRAG_GRIP_HTML}</span>
                </div>
                <span class="opencve-widget-header-title">New Widget</span>
                <div class="opencve-widget-header-actions opencve-widget-header-actions-right">
                    <a class="btn btn-box-tool configure-widget"><i class="fa fa-edit"></i></a>
                    <a class="btn btn-box-tool delete-btn"><i class="fa fa-remove"></i></a>
                </div>
            </div>
            <div class="box-body">${content}</div>
          </div>
        `;

        const gridItem = grid.makeWidget(element, widget);

        // Add delete functionality
        element.querySelector('.delete-btn').addEventListener('click', () => {
          grid.removeWidget(element);
          saveDashboardToServer();
        });

        $('#modal-add-widget').modal('hide');
        $(gridStackElement).find('.grid-stack-empty-state').remove();
        $(gridStackElement).off('click', '#dashboard-add-first-widget');
        saveDashboardToServer();

        // Scroll to the new element
        $('html, body').animate({
            scrollTop: $(element).offset().top - 100
        }, 600);
    });

    function collectWidgetsFromGrid() {
      const widgets = [];
      const gridItems = grid.engine.nodes;
      gridItems.forEach(node => {
        if (node.el && node.el.dataset.config !== undefined) {
          widgets.push({
            x: node.x,
            y: node.y,
            w: node.w,
            h: node.h,
            id: node.id,
            type: node.el.dataset.type,
            config: JSON.parse(node.el.dataset.config),
            title: node.el.dataset.title,
          });
        }
      });
      return widgets;
    }

    function saveDashboardToServer() {
      var widgets = collectWidgetsFromGrid();
      var payload = dashboardsList.length ? { dashboard_id: currentDashboardId, widgets: widgets } : widgets;
      $.ajax({
        url: SAVE_DASHBOARD_URL,
        type: "POST",
        contentType: "application/json",
        data: JSON.stringify(payload),
        error: function (error) {
          console.error("Error saving dashboard", error);
        }
      });
    }

    var dashboardSaveTimeout;
    grid.on('change', function () {
      resizeCveCharts();
      clearTimeout(dashboardSaveTimeout);
      dashboardSaveTimeout = setTimeout(function () {
        saveDashboardToServer();
      }, 600);
    });
    grid.on('resize', resizeCveCharts);
    grid.on('resizestop', resizeCveCharts);

    // Resizing must not move the widget. GridStack scrolls the page when the
    // pointer nears the edge, and it shrinks the grid as the widget gets
    // shorter. Either change shifts the scroll position, so the widget slides
    // while its corner is dragged. Hold that scroll still. Only the drag
    // handle moves a widget.
    GridStack.Utils.updateScrollResize = function () {};

    function dashboardScrollParent(el) {
      var node = el && el.parentElement;
      while (node && node !== document.body && node !== document.documentElement) {
        var style = window.getComputedStyle(node);
        if (/(auto|scroll)/.test(style.overflowY) || /(auto|scroll)/.test(style.overflow)) {
          return node;
        }
        node = node.parentElement;
      }
      return document.scrollingElement || document.documentElement;
    }

    function naturalDashboardGridHeight() {
      return grid.getRow() * grid.getCellHeight(true);
    }

    var resizeScrollLock = null;

    function holdDashboardScroll(lock) {
      if (!lock) return;
      if (grid.el.getBoundingClientRect().height + 0.5 < lock.height) {
        grid.el.style.height = lock.height + 'px';
      }
      if (lock.scrollEl.scrollTop + 0.5 < lock.scrollTop) {
        lock.scrollEl.scrollTop = lock.scrollTop;
      }
    }

    function trimDashboardGridHeight() {
      if (resizeScrollLock) return;
      var natural = naturalDashboardGridHeight();
      if (grid.el.getBoundingClientRect().height <= natural + 1) return;
      var scrollEl = dashboardScrollParent(grid.el);
      var extraStarts = grid.el.getBoundingClientRect().top + natural;
      if (extraStarts < scrollEl.getBoundingClientRect().bottom - 1) return;
      grid.el.classList.add('opencve-grid-resizing');
      grid.el.style.height = natural + 'px';
      grid.el.classList.remove('opencve-grid-resizing');
    }

    grid.on('resizestart', function () {
      var scrollEl = dashboardScrollParent(grid.el);
      grid.el.classList.add('opencve-grid-resizing');
      resizeScrollLock = {
        scrollEl: scrollEl,
        scrollTop: scrollEl.scrollTop,
        height: grid.el.getBoundingClientRect().height
      };
    });
    grid.on('resize', function () {
      holdDashboardScroll(resizeScrollLock);
    });
    grid.on('resizestop', function () {
      var lock = resizeScrollLock;
      resizeScrollLock = null;
      window.requestAnimationFrame(function () {
        if (lock) {
          var natural = naturalDashboardGridHeight();
          grid.el.style.height = natural + 'px';
          var needed = lock.scrollTop + lock.scrollEl.clientHeight;
          var shortfall = needed - lock.scrollEl.scrollHeight;
          if (shortfall > 0.5) {
            grid.el.style.height = (natural + shortfall) + 'px';
          }
          if (lock.scrollEl.scrollTop + 0.5 < lock.scrollTop) {
            lock.scrollEl.scrollTop = lock.scrollTop;
          }
        }
        grid.el.classList.remove('opencve-grid-resizing');
      });
    });
    dashboardScrollParent(grid.el).addEventListener('scroll', trimDashboardGridHeight);

    var CVE_CHART_INTERVAL_HINTS = {
      "7d": "Grouped by day",
      "15d": "Grouped by day",
      "30d": "Grouped by week",
      "90d": "Grouped by week",
      "365d": "Grouped by month"
    };
    var CVE_CHART_RANKED_GROUPS = ["vendor", "product", "cwe"];

    // Light purple fill under a single trend series, sized to the chart area.
    function cveAreaGradient(context) {
      var chart = context.chart;
      var area = chart.chartArea;
      if (!area) {
        return "rgba(110, 86, 232, 0.16)";
      }
      var gradient = chart.ctx.createLinearGradient(0, area.top, 0, area.bottom);
      gradient.addColorStop(0, "rgba(110, 86, 232, 0.28)");
      gradient.addColorStop(1, "rgba(110, 86, 232, 0.08)");
      return gradient;
    }

    // Entries of the custom legend: donut slices with their count, or line series.
    function cveLegendItems(chart) {
      if (chart.config.type !== "doughnut") {
        return chart.data.datasets.map(function (dataset) {
          return { label: String(dataset.label), value: "", color: dataset.borderColor };
        });
      }
      var dataset = chart.data.datasets[0];
      if (!dataset) {
        return [];
      }
      var values = dataset.data || [];
      var colors = dataset.backgroundColor;
      return (chart.data.labels || []).map(function (label, index) {
        return {
          label: String(label),
          value: String(values[index] == null ? 0 : values[index]),
          color: Array.isArray(colors) ? colors[index] : colors
        };
      });
    }

    // Widest label and widest count of the custom legend, in pixels.
    function cveLegendMetrics(chart) {
      var ctx = chart.ctx;
      ctx.save();
      var maxLabel = 0;
      var maxValue = 0;
      cveLegendItems(chart).forEach(function (item) {
        ctx.font = "12px sans-serif";
        maxLabel = Math.max(maxLabel, ctx.measureText(item.label).width);
        ctx.font = "600 12px sans-serif";
        maxValue = Math.max(maxValue, ctx.measureText(item.value).width);
      });
      ctx.restore();
      return { label: maxLabel, value: maxValue };
    }

    // Width of a legend on the left or right, capped so the chart keeps most of the room.
    function cveSideLegendWidth(chart) {
      var metrics = cveLegendMetrics(chart);
      var needed = Math.ceil(12 + 16 + metrics.label + (metrics.value ? 12 + metrics.value : 0) + 10);
      var ratio = chart.config.type === "doughnut" ? 0.58 : 0.4;
      var cap = Math.max(110, Math.floor((chart.width || 280) * ratio));
      return Math.min(needed, cap);
    }

    // Columns and rows of a donut legend drawn above or below the donut.
    function cveDonutLegendGrid(chart) {
      var metrics = cveLegendMetrics(chart);
      var count = (chart.data.labels || []).length;
      var gap = 16;
      var available = Math.max(60, (chart.width || 280) - 12);
      var itemWidth = Math.min(Math.ceil(16 + metrics.label + 12 + metrics.value), available);
      var columns = Math.max(1, Math.min(count, Math.floor((available + gap) / (itemWidth + gap))));
      var rows = Math.ceil(count / columns);
      var lineHeight = 20;
      var maxHeight = Math.max(20, Math.floor((chart.height || 200) * 0.45));
      if (rows * lineHeight > maxHeight) {
        lineHeight = Math.max(14, maxHeight / rows);
      }
      return {
        columns: columns,
        itemWidth: itemWidth,
        gap: gap,
        lineHeight: lineHeight,
        height: Math.ceil(rows * lineHeight) + 8
      };
    }

    // Draw one legend entry between left and right: swatch, label, then the count if any.
    function cveDrawLegendItem(ctx, item, left, right, cy) {
      ctx.fillStyle = item.color || "#382ca3";
      ctx.beginPath();
      if (ctx.roundRect) {
        ctx.roundRect(left, cy - 5, 10, 10, 2);
      } else {
        ctx.rect(left, cy - 5, 10, 10);
      }
      ctx.fill();
      ctx.font = "600 12px sans-serif";
      ctx.fillStyle = "#1f2430";
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      ctx.fillText(item.value, right, cy);
      var valueWidth = ctx.measureText(item.value).width;
      ctx.font = "12px sans-serif";
      ctx.fillStyle = "#3d4454";
      ctx.textAlign = "left";
      var labelX = left + 16;
      var labelMax = right - labelX - (item.value ? valueWidth + 12 : 0);
      ctx.fillText(cveFitText(ctx, item.label, labelMax), labelX, cy);
    }

    // Auto donut legend: right or bottom, whichever leaves the larger donut.
    function cveAutoDonutLegendPosition(chart) {
      var width = chart.width || 280;
      var height = chart.height || 200;
      var rightDiameter = Math.min(width - cveSideLegendWidth(chart) - 4, height - 8);
      var bottomDiameter = Math.min(width - 8, height - cveDonutLegendGrid(chart).height - 8);
      return rightDiameter >= bottomDiameter ? "right" : "bottom";
    }

    function cveLegendPosition(chart) {
      var options = chart.options.plugins.cveLegend;
      var position = (options && options.position) || "auto";
      if (position === "auto") {
        return chart.config.type === "doughnut" ? cveAutoDonutLegendPosition(chart) : "bottom";
      }
      return position;
    }

    // Donuts always use the custom legend; lines only on the sides, where the
    // native one is squeezed next to the y axis. Bars and single lines have none.
    function cveUsesCustomLegend(chart) {
      if (chart.config.type === "doughnut") {
        return true;
      }
      var position = cveLegendPosition(chart);
      return chart.config.type === "line" && chart.data.datasets.length > 1 &&
        (position === "left" || position === "right");
    }

    // Shorten a legend label with an ellipsis so it fits in maxWidth pixels.
    function cveFitText(ctx, text, maxWidth) {
      if (maxWidth <= 0) {
        return "";
      }
      if (ctx.measureText(text).width <= maxWidth) {
        return text;
      }
      var fitted = text;
      while (fitted.length > 1 && ctx.measureText(fitted + "…").width > maxWidth) {
        fitted = fitted.slice(0, -1);
      }
      return fitted + "…";
    }

    // Resize every CVE chart to its widget, after a grid move or resize.
    function resizeCveCharts() {
      if (typeof Chart === "undefined") {
        return;
      }
      $(gridStackElement).find("[data-cve-chart] canvas").each(function () {
        var chart = Chart.getChart(this);
        if (chart) {
          chart.resize();
        }
      });
    }

    // Build the Chart.js charts of a widget from its JSON payload. jQuery .html()
    // does not run inline scripts, so this runs after each widget injection.
    function initCveCharts(root) {
      if (typeof Chart === "undefined") {
        return;
      }
      $(root).find("[data-cve-chart]").each(function () {
        var $box = $(this);
        var raw = $box.find("textarea.cve-chart-payload").val();
        var canvas = $box.find("canvas")[0];
        if (!raw || !canvas) {
          return;
        }
        var payload;
        try {
          payload = JSON.parse(raw);
        } catch (error) {
          return;
        }
        var existing = Chart.getChart(canvas);
        if (existing) {
          existing.destroy();
        }
        var chartType = payload.chart === "donut" ? "doughnut" : (payload.chart === "line" || payload.chart === "area" ? "line" : "bar");
        var isDonut = payload.chart === "donut";
        var datasets = (payload.datasets || []).map(function (dataset) {
          var color = dataset.color || "#6E56E8";
          var sliceColors = dataset.colors && dataset.colors.length ? dataset.colors : null;
          var multiColor = sliceColors && sliceColors.some(function (item) {
            return item !== sliceColors[0];
          });
          var backgroundColor = sliceColors || color;
          if (dataset.fill && !sliceColors) {
            backgroundColor = cveAreaGradient;
          }
          return {
            label: dataset.label,
            data: dataset.data,
            borderColor: isDonut ? "#fff" : (multiColor ? sliceColors : color),
            backgroundColor: backgroundColor,
            fill: !!dataset.fill,
            borderWidth: isDonut ? 2 : (chartType === "line" ? 2 : 1),
            borderDash: dataset.dashed ? [5, 5] : [],
            tension: 0.35,
            pointRadius: dataset.dashed ? 0 : (chartType === "line" ? 4 : 0),
            pointHoverRadius: chartType === "line" && !dataset.dashed ? 5 : 0,
            pointBackgroundColor: color,
            pointBorderColor: color,
            pointBorderWidth: 0
          };
        });
        var isHorizontal = payload.chart === "horizontal_bar";
        var isBar = chartType === "bar";
        var legendPosition = payload.legend || "auto";
        if (legendPosition === "auto" && !isDonut) {
          legendPosition = "bottom";
        }
        var options = {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              display: !isDonut && !isBar && datasets.length > 1 &&
                (legendPosition === "top" || legendPosition === "bottom"),
              position: legendPosition === "top" ? "top" : "bottom"
            },
            cveLegend: {
              position: legendPosition
            },
            cveCenter: {
              total: payload.center_total
            }
          }
        };
        if (isBar) {
          options.layout = {
            padding: isHorizontal ? { top: 4, right: 28, bottom: 0, left: 0 } : { top: 18, right: 8, bottom: 0, left: 0 }
          };
        }
        if (payload.chart !== "donut") {
          options.scales = {
            x: { beginAtZero: true, ticks: { precision: 0 } },
            y: { beginAtZero: true, ticks: { precision: 0 } }
          };
        }
        if (isHorizontal) {
          options.indexAxis = "y";
        }
        new Chart(canvas, {
          type: chartType,
          data: { labels: payload.labels || [], datasets: datasets },
          options: options,
          plugins: [{
            id: "cveLegend",
            beforeLayout: function (chart) {
              if (!cveUsesCustomLegend(chart)) {
                return;
              }
              var position = cveLegendPosition(chart);
              var isDonutChart = chart.config.type === "doughnut";
              var base = isDonutChart ? 4 : 0;
              var padding = { top: base, right: base, bottom: base, left: base };
              if (position === "left" || position === "right") {
                padding[position] = cveSideLegendWidth(chart);
              } else if (isDonutChart && (position === "top" || position === "bottom")) {
                padding[position] = cveDonutLegendGrid(chart).height + 4;
              }
              chart.options.layout.padding = padding;
            },
            afterDraw: function (chart) {
              if (!cveUsesCustomLegend(chart)) {
                return;
              }
              var position = cveLegendPosition(chart);
              var items = cveLegendItems(chart);
              if (position === "hidden" || !items.length) {
                return;
              }
              var ctx = chart.ctx;
              var area = chart.chartArea;
              var padding = chart.options.layout.padding;
              ctx.save();
              if (position === "top" || position === "bottom") {
                var grid = cveDonutLegendGrid(chart);
                var blockWidth = grid.columns * grid.itemWidth + (grid.columns - 1) * grid.gap;
                var x0 = Math.max(6, (chart.width - blockWidth) / 2);
                var top = position === "top" ? 4 : chart.height - grid.height + 4;
                items.forEach(function (item, index) {
                  var x = x0 + (index % grid.columns) * (grid.itemWidth + grid.gap);
                  var cy = top + Math.floor(index / grid.columns) * grid.lineHeight + grid.lineHeight / 2;
                  cveDrawLegendItem(ctx, item, x, x + grid.itemWidth, cy);
                });
              } else {
                var lineHeight = 22;
                var block = items.length * lineHeight;
                var areaHeight = Math.max(0, area.bottom - area.top);
                if (block > areaHeight) {
                  lineHeight = Math.max(14, areaHeight / items.length);
                  block = items.length * lineHeight;
                }
                var y0 = area.top + Math.max(0, (areaHeight - block) / 2);
                var left = position === "left" ? 6 : chart.width - padding.right + 12;
                var right = position === "left" ? padding.left - 12 : chart.width - 6;
                items.forEach(function (item, index) {
                  cveDrawLegendItem(ctx, item, left, right, y0 + index * lineHeight + lineHeight / 2);
                });
              }
              ctx.restore();
            }
          }, {
            id: "cveBarValues",
            beforeLayout: function (chart) {
              if (chart.config.type !== "bar" || chart.options.indexAxis !== "y") {
                return;
              }
              var values = (chart.data.datasets[0] && chart.data.datasets[0].data) || [];
              var ctx = chart.ctx;
              ctx.save();
              ctx.font = "600 12px sans-serif";
              var width = 16;
              values.forEach(function (value) {
                width = Math.max(width, ctx.measureText(String(value == null ? 0 : value)).width + 14);
              });
              ctx.restore();
              chart.options.layout.padding = { top: 4, right: Math.ceil(width), bottom: 0, left: 0 };
            },
            afterDatasetsDraw: function (chart) {
              if (chart.config.type !== "bar") {
                return;
              }
              var dataset = chart.data.datasets[0];
              var meta = chart.getDatasetMeta(0);
              if (!dataset || !meta || meta.hidden) {
                return;
              }
              var horizontal = chart.options.indexAxis === "y";
              var ctx = chart.ctx;
              ctx.save();
              ctx.fillStyle = "#1f2430";
              ctx.font = "600 12px sans-serif";
              meta.data.forEach(function (bar, index) {
                if (!bar || meta.data[index].hidden) {
                  return;
                }
                var text = String(dataset.data[index] == null ? 0 : dataset.data[index]);
                if (horizontal) {
                  ctx.textAlign = "left";
                  ctx.textBaseline = "middle";
                  ctx.fillText(text, bar.x + 6, bar.y);
                } else {
                  ctx.textAlign = "center";
                  ctx.textBaseline = "bottom";
                  ctx.fillText(text, bar.x, bar.y - 4);
                }
              });
              ctx.restore();
            }
          }, {
            id: "cveCenter",
            afterDraw: function (chart) {
              var total = chart.options.plugins.cveCenter && chart.options.plugins.cveCenter.total;
              if (total === null || total === undefined || chart.config.type !== "doughnut") {
                return;
              }
              var ctx = chart.ctx;
              var area = chart.chartArea;
              var x = (area.left + area.right) / 2;
              var y = (area.top + area.bottom) / 2;
              ctx.save();
              ctx.textAlign = "center";
              ctx.textBaseline = "middle";
              ctx.fillStyle = "#333";
              ctx.font = "600 22px sans-serif";
              ctx.fillText(String(total), x, y - 8);
              ctx.font = "12px sans-serif";
              ctx.fillStyle = "#777";
              ctx.fillText("CVEs", x, y + 12);
              ctx.restore();
            }
          }]
        });
      });
      requestAnimationFrame(resizeCveCharts);
    }

    // Show the help text of the source selected in a type select.
    function cveChartSyncSourceHelp($scope, $select) {
      $scope.find(".cve-chart-source-help").text($select.find("option:selected").data("help") || "");
    }

    // Show the view or project select that matches the source type of a row.
    function cveChartSyncRow($row) {
      var $type = $row.find("[name=series_type], [name=source_type]").first();
      var type = $type.val();
      $row.find(".cve-chart-series-view").toggle(type === "view");
      $row.find(".cve-chart-series-project").toggle(type === "project");
      cveChartSyncSourceHelp($row, $type);
    }

    // Wire the trend and breakdown config forms: dependent fields, series rows,
    // compare checkbox, interval hint and limit visibility.
    function initCveChartConfig(root) {
      var $form = $(root).find("form.cve-chart-config");
      if (!$form.length) {
        return;
      }

      function syncAllRows() {
        if ($form.data("chart-config") === "breakdown") {
          var $sourceType = $form.find("[name=source_type]");
          var sourceType = $sourceType.val();
          $form.find(".cve-chart-series-view").toggle(sourceType === "view");
          $form.find(".cve-chart-series-project").toggle(sourceType === "project");
          cveChartSyncSourceHelp($form.find(".cve-chart-source"), $sourceType);
        } else {
          $form.find(".cve-chart-series-row").each(function () {
            cveChartSyncRow($(this));
          });
        }
        var count = $form.find(".cve-chart-series-row").length;
        $form.find(".cve-chart-remove-series").toggle(count > 1);
        var $add = $form.find(".cve-chart-add-series");
        $add.prop("disabled", count >= 4);
        var $compare = $form.find(".cve-chart-compare");
        if ($form.data("chart-config") === "trend") {
          if (count === 1) {
            $compare.show();
          } else {
            $compare.hide();
            $compare.find("input").prop("checked", false);
          }
        }
        syncLegend();
      }

      function syncInterval() {
        var period = $form.find("[name=period]").val();
        $form.find(".cve-chart-interval-hint").text(CVE_CHART_INTERVAL_HINTS[period] || "");
      }

      function syncLimit() {
        var group = $form.find("[name=group_by]").val();
        var ranked = CVE_CHART_RANKED_GROUPS.indexOf(group) !== -1;
        $form.find(".cve-chart-limit-field").toggle(ranked);
      }

      // Bars never have a legend, and a single trend line only gets one when compared.
      function syncLegend() {
        var visible;
        if ($form.data("chart-config") === "breakdown") {
          visible = $form.find("[name=chart]").val() === "donut";
        } else {
          visible = $form.find(".cve-chart-series-row").length > 1 ||
            $form.find("[name=compare_previous]").is(":checked");
        }
        $form.find(".cve-chart-legend-field").toggle(visible);
      }

      $form.on("focus", "[name=series_type]", function () {
        $(this).data("prev", $(this).val());
      });
      $form.on("change", "[name=series_type], [name=source_type]", function () {
        var $select = $(this);
        if ($select.attr("name") === "series_type" && $select.val() === "organization") {
          var $row = $select.closest(".cve-chart-series-row");
          var duplicates = $form.find(".cve-chart-series-row").not($row).find("[name=series_type]").filter(function () {
            return $(this).val() === "organization";
          });
          if (duplicates.length) {
            $select.val($select.data("prev") || "project");
          }
        }
        syncAllRows();
      });
      $form.on("change", "[name=period]", syncInterval);
      $form.on("change", "[name=group_by]", function () {
        var group = $(this).val();
        var ranked = CVE_CHART_RANKED_GROUPS.indexOf(group) !== -1;
        $form.find("[name=chart]").val(ranked ? "horizontal_bar" : "donut");
        syncLimit();
        syncLegend();
      });
      $form.on("change", "[name=chart], [name=compare_previous]", syncLegend);
      $form.on("click", ".cve-chart-add-series", function () {
        if ($form.find(".cve-chart-series-row").length >= 4) {
          return;
        }
        // Organization subscriptions can only be charted once.
        var hasOrganization = $form.find("[name=series_type]").filter(function () {
          return $(this).val() === "organization";
        }).length > 0;
        var $prototype = $(root).find(".cve-chart-series-prototype .cve-chart-series-row").first().clone();
        $prototype.find("select").each(function () {
          if ($(this).attr("name") === "series_type") {
            $(this).val(hasOrganization ? "project" : "organization");
          } else {
            $(this).val("");
          }
        });
        $form.find(".cve-chart-series-list").append($prototype);
        syncAllRows();
      });
      $form.on("click", ".cve-chart-remove-series", function () {
        if ($form.find(".cve-chart-series-row").length <= 1) {
          return;
        }
        $(this).closest(".cve-chart-series-row").remove();
        syncAllRows();
      });

      syncAllRows();
      syncInterval();
      syncLimit();
    }

    function loadWidgetData(element) {
      var widgetElement = $(element);
      var widgetId = widgetElement.attr("gs-id");
      var url = LOAD_WIDGET_DATA_URL.replace("$WIDGET_ID$", widgetId);
      if (currentDashboardId) {
        url += (url.indexOf('?') >= 0 ? '&' : '?') + 'dashboard_id=' + encodeURIComponent(currentDashboardId);
      }

      $.get(url, function(data) {
          if (data.html) {
              widgetElement.find(".widget-content").html(data.html);
              initCveCharts(widgetElement);
          } else {
              widgetElement.find(".widget-content").html("<p>An error occurred while loading the widget.</p>");
          }
          widgetElement.find(".widget-loader").hide();
      }).fail(function() {
          widgetElement.find(".widget-content").html("<p>An error occurred while loading the widget.</p>");
          widgetElement.find(".widget-loader").hide();
      });
    }

    function loadDashboard(dashboardId, onLoaded) {
      currentDashboardId = dashboardId || null;
      var loadUrl = LOAD_DASHBOARD_URL;
      if (currentDashboardId) {
        loadUrl += (loadUrl.indexOf('?') >= 0 ? '&' : '?') + 'dashboard_id=' + encodeURIComponent(currentDashboardId);
      }

      grid.removeAll(true);

      $.getJSON(loadUrl, function (data) {
        $(gridStackElement).find('.grid-stack-empty-state').remove();
        $(gridStackElement).off('click', '#dashboard-add-first-widget');

        const widgets = (data && data.widgets) ? data.widgets : [];
        if (widgets.length === 0) {
          var emptyHtml = '<div class="grid-stack-empty-state" style="text-align:center;padding:80px 20px;">';
          emptyHtml += '<p style="font-size:18px;margin-bottom:20px;color:#666;">Add your first widget</p>';
          emptyHtml += '<button type="button" class="btn btn-primary btn-primary-outline btn-add-widget grid-stack-empty-add-widget" id="dashboard-add-first-widget"><i class="fa fa-plus"></i> Add Widget</button>';
          emptyHtml += '</div>';
          $(gridStackElement).append(emptyHtml);
          $(gridStackElement).on('click', '#dashboard-add-first-widget', function () {
            $('#modal-add-widget').modal('show');
          });
          if (typeof onLoaded === 'function') {
            onLoaded();
          }
          return;
        }

        widgets.forEach(widget => {
          const element = document.createElement('div');
          element.dataset.config = JSON.stringify(widget.config);
          element.dataset.type = widget.type;
          element.dataset.title = widget.title;

          element.innerHTML = `
            <div class="grid-stack-item-content box box-primary">
              <div class="box-header opencve-widget-header">
                  <div class="opencve-widget-header-actions opencve-widget-header-actions-left">
                      <span class="btn btn-box-tool drag-widget opencve-widget-drag-handle" role="button" tabindex="-1" title="Drag to move" aria-label="Drag to move">${WIDGET_DRAG_GRIP_HTML}</span>
                  </div>
                  <span class="opencve-widget-header-title">${sanitizeText(widget.title)}</span>
                  <div class="opencve-widget-header-actions opencve-widget-header-actions-right">
                      <a class="btn btn-box-tool configure-widget"><i class="fa fa-edit"></i></a>
                      <a class="btn btn-box-tool delete-btn"><i class="fa fa-remove"></i></a>
                  </div>
              </div>
              <div class="box-body">
                <div class="widget-content"></div>
                <div class="widget-loader center">
                  <i class="fa fa-spinner fa-spin"></i> Loading...
                </div>
              </div>
            </div>
          `;

          grid.makeWidget(element, widget);

          element.querySelector('.delete-btn').addEventListener('click', () => {
            grid.removeWidget(element);
            saveDashboardToServer();
          });

          grid.save(true);
          loadWidgetData(element);
        });
        if (typeof onLoaded === 'function') {
          onLoaded();
        }
      });

      if (dashboardsList.length) {
        renderDashboardTabs();
      }
    }

    if (dashboardsList.length) {
      renderDashboardTabs();
    }
    loadDashboard(currentDashboardId || defaultDashboardId);

    $('#dashboard-tabs-container').on('click', '.tab-switch', function (e) {
      e.preventDefault();
      var id = $(this).closest('.dashboard-tab').data('dashboard-id');
      if (id && id !== currentDashboardId) {
        loadDashboard(id);
      }
    });

    $('#dashboard-tabs-container').on('click', '.dashboard-add-widget', function (e) {
      e.preventDefault();
      e.stopPropagation();
      var tabId = $(this).closest('.dashboard-tab').data('dashboard-id');
      function openAddWidgetModal() {
        $('#modal-add-widget').modal('show');
      }
      if (tabId && tabId !== currentDashboardId) {
        loadDashboard(tabId, openAddWidgetModal);
      } else {
        openAddWidgetModal();
      }
    });

    $('#dashboard-tabs-container').on('click', '#dashboard-add-tab', function (e) {
      e.preventDefault();
      $.ajax({
        url: CREATE_DASHBOARD_URL,
        type: 'POST',
        contentType: 'application/json',
        data: JSON.stringify({})
      }).done(function (res) {
        dashboardsList.push({ id: res.id, name: res.name, is_default: false });
        renderDashboardTabs();
        loadDashboard(res.id);
      }).fail(function (xhr) {
        var msg = (xhr.responseJSON && xhr.responseJSON.error) ? xhr.responseJSON.error : null;
        showDashboardError(msg);
      });
    });

    var dashboardIdToDelete = null;

    $(document).on('click', '.js-dashboard-remove-tab', function (e) {
      if (!$(this).closest('#dashboard-tabs-container').length) return;
      e.preventDefault();
      e.stopPropagation();
      var $tab = $(this).closest('.dashboard-tab');
      var id = $tab.data('dashboard-id');
      if (!id) return;
      dashboardIdToDelete = id;
      $('#modal-delete-dashboard').modal('show');
    });

    $('#modal-delete-dashboard').on('click', '#dashboard-delete-confirm-btn', function () {
      var id = dashboardIdToDelete;
      if (!id) return;
      $('#modal-delete-dashboard').modal('hide');
      dashboardIdToDelete = null;
      $.ajax({
        url: DELETE_DASHBOARD_URL,
        type: 'POST',
        contentType: 'application/json',
        data: JSON.stringify({ dashboard_id: id })
      }).done(function (res) {
        dashboardsList = dashboardsList.filter(function (d) { return d.id !== id; });
        if (res.new_default_id) {
          dashboardsList.forEach(function (d) { d.is_default = d.id === res.new_default_id; });
          defaultDashboardId = res.new_default_id;
        }
        var wasCurrent = id === currentDashboardId;
        if (wasCurrent) {
          currentDashboardId = defaultDashboardId || (dashboardsList[0] && dashboardsList[0].id) || null;
          loadDashboard(currentDashboardId);
        }
        renderDashboardTabs();
      }).fail(function (xhr) {
        var msg = (xhr.responseJSON && xhr.responseJSON.error) ? xhr.responseJSON.error : null;
        showDashboardError(msg);
      });
    });

    $('#dashboard-tabs-container').on('mousedown', '.dashboard-set-default', function (e) {
      e.preventDefault();
      e.stopPropagation();
      var id = $(this).closest('.dashboard-tab').data('dashboard-id');
      if (!id) return;
      $.ajax({
        url: UPDATE_DASHBOARD_URL,
        type: 'POST',
        contentType: 'application/json',
        data: JSON.stringify({ dashboard_id: id, set_default: true })
      }).done(function () {
        dashboardsList.forEach(function (d) { d.is_default = d.id === id; });
        defaultDashboardId = id;
        renderDashboardTabs();
      }).fail(function (xhr) {
        var msg = (xhr.responseJSON && xhr.responseJSON.error) ? xhr.responseJSON.error : null;
        showDashboardError(msg);
      });
    });

    $('#dashboard-tabs-container').on('mousedown', '.dashboard-rename', function (e) {
      e.preventDefault();
      e.stopPropagation();
      var $tab = $(this).closest('.dashboard-tab');
      var id = $tab.data('dashboard-id');
      var $label = $tab.find('.tab-switch');
      var currentName = $label.contents().filter(function () { return this.nodeType === 3; }).text().trim().replace(/\s*Default\s*$/, '').trim();
      var $input = $('<input type="text" class="form-control input-sm" style="width:120px;display:inline-block;">').val(currentName);
      $label.html($input);
      $input.focus().select().on('blur keydown', function (ev) {
        if (ev.type === 'keydown' && ev.which !== 13) return;
        ev.preventDefault();
        var newName = $input.val().trim();
        $input.off('blur keydown');
        if (!newName) {
          $label.html(sanitizeText(currentName) + ($tab.data('is-default') ? ' <i class="fa fa-star dashboard-tab-default-icon" title="Default"></i>' : ''));
          return;
        }
        $.ajax({
          url: UPDATE_DASHBOARD_URL,
          type: 'POST',
          contentType: 'application/json',
          data: JSON.stringify({ dashboard_id: id, name: newName })
        }).done(function (res) {
          var d = dashboardsList.find(function (x) { return x.id === id; });
          if (d) d.name = res.name || newName;
          $tab.data('is-default', $tab.data('is-default'));
          $label.html(sanitizeText(d ? d.name : newName) + ($tab.data('is-default') ? ' <i class="fa fa-star dashboard-tab-default-icon" title="Default"></i>' : ''));
        }).fail(function (xhr) {
          $label.html(sanitizeText(currentName) + ($tab.data('is-default') ? ' <i class="fa fa-star dashboard-tab-default-icon" title="Default"></i>' : ''));
          var msg = (xhr.responseJSON && xhr.responseJSON.error) ? xhr.responseJSON.error : null;
          showDashboardError(msg);
        });
      });
    });

    $(".grid-stack").on("click", ".configure-widget", function () {
      let widgetElement = $(this).closest(".grid-stack-item");
      let widgetConfig = JSON.parse(widgetElement.attr("data-config") || "{}");
      let widgetType = widgetElement.attr("data-type");
      let widgetTitle = widgetElement.attr("data-title");

      $.post(LOAD_WIDGET_CONFIG_URL.replace("$WIDGET_TYPE$", widgetType), JSON.stringify({title: widgetTitle, config: widgetConfig}), function (data) {
        let originalContent = widgetElement.find(".box-body").html();

        // Replace the content with the new one
        widgetElement.find(".box-body").html(`
            <div class="widget-config-container">
                ${data.html}
                <div class="config-buttons text-right mt-2">
                    <button class="btn btn-secondary btn-sm cancel-config">Cancel</button>
                    <button class="btn btn-primary btn-sm save-config">Save</button>
                </div>
            </div>
        `);
        initCveChartConfig(widgetElement);

        // Cancel button
        widgetElement.find(".cancel-config").on("click", function () {
          widgetElement.find(".box-body").html(originalContent);
          initCveCharts(widgetElement);
        });

        // Confirm button
        widgetElement.find(".save-config").on("click", function () {
          let formData = widgetElement.find("form").serializeArray();
          let config = {};
          formData.forEach(item => {
            if (Object.prototype.hasOwnProperty.call(config, item.name)) {
              if (Array.isArray(config[item.name])) {
                config[item.name].push(item.value);
              } else {
                config[item.name] = [config[item.name], item.value];
              }
            } else {
              config[item.name] = item.value;
            }
          });

          widgetElement.attr("data-title", config.title);
          widgetElement.find(".opencve-widget-header-title").text(config.title);
          delete config.title;

          // Render the type with the config
          var widgetId = widgetElement.attr("gs-id");
          $.post(RENDER_WIDGET_DATA_URL.replace("$WIDGET_TYPE$", widgetType), {id: widgetId, config: JSON.stringify(config)}, function (renderData) {
            widgetElement.find(".box-body").html(renderData.html);
            widgetElement.attr("data-config", JSON.stringify(renderData.config));
            initCveCharts(widgetElement);
            saveDashboardToServer();
          });

        });

      });
    });
  }

  /*
   CVE List Page - Dynamic Query Builder
  */
  if ($('#dynamic-query-builder').length) {
    const $modal = $('#queryBuilderModal');
    const $builder = $('#dynamic-query-builder');
    const $queryOutput = $('#id_q');
    const $modalQueryDisplay = $('#modal-query-display');
    const queryDisplayPlaceholder = "Query will appear here as you build it...";

    function updateQuery(params) {
        let queryParts = [];

        const addQueryPart = (field, value) => {
            if (value && value.trim()) {
                const trimmedValue = value.trim();

                if (field === 'cve') {
                    queryParts.push(`cve:${trimmedValue.toUpperCase()}`);
                } else if (['description', 'title', 'cwe', 'vendor', 'product', 'userTag', 'project'].includes(field)) {
                    const requiresQuotes = /[\s\:\?\*]/.test(trimmedValue);
                    const formattedValue = requiresQuotes ? `\"${trimmedValue}\"` : trimmedValue;
                    queryParts.push(`${field}:${formattedValue}`);
                }
            }
        };

        // 1. Process static, CWE & repeatable fields
        ['cve', 'description', 'title', 'cwe', 'vendor', 'product', 'userTag', 'project'].forEach(fieldType => {
            $builder.find(`.query-builder-input[data-field="${fieldType}"]`).each(function() {
                addQueryPart(fieldType, $(this).val());
            });
        });

        // 2. Process CVSS
        const cvssVersion = $builder.find('.cvss-version').val();
        const cvssOperator = $builder.find('.cvss-operator').val();
        const cvssScoreRaw = $builder.find('.cvss-score').val().trim();
        if (cvssVersion && cvssOperator && cvssScoreRaw !== '' && !isNaN(parseInt(cvssScoreRaw))) {
            let score = parseInt(cvssScoreRaw);
            if (score >= 0 && score <= 10) {
                queryParts.push(`${cvssVersion}${cvssOperator}${score}`);
            }
        }

        // 3. Process KEV
        const kevChecked = $builder.find('#query-builder-kev').is(':checked');
        if (kevChecked) {
            queryParts.push('kev:true');
        }

        // 4. Process EPSS
        const epssOperator = $builder.find('.epss-operator').val();
        const epssScoreRaw = $builder.find('.epss-score').val().trim();
        if (epssOperator && epssScoreRaw !== '' && !isNaN(parseInt(epssScoreRaw))) {
            let score = parseInt(epssScoreRaw);
            if (score >= 0 && score <= 100) {
                queryParts.push(`epss${epssOperator}${score}`);
            }
        }

        // 5. Process Date Filter
        const dateField = $builder.find('.date-field').val();
        const dateOperator = $builder.find('.date-operator').val();
        const dateValue = $builder.find('.date-value').val().trim();
        if (dateField && dateOperator && dateValue) {
            queryParts.push(`${dateField}${dateOperator}${dateValue}`);
        }

        // Log the final query
        const finalQuery = queryParts.join(' AND ');
        if (finalQuery.trim() === '') {
            $modalQueryDisplay.text(queryDisplayPlaceholder).addClass('text-muted');
        } else {
            $modalQueryDisplay.text(finalQuery).removeClass('text-muted');
        }

        // Enable/disable the Apply button
        const $applyButton = $modal.find('#apply-modal-query');
        if (finalQuery.trim() === '') {
            $applyButton.prop('disabled', true);
        } else {
            $applyButton.prop('disabled', false);
        }
    }

    // Event listener for regular inputs (text, number, non-select2 selects)
    $modal.on('input change', '.query-builder-input:not(.select2-hidden-accessible)', updateQuery);

    // Specific listener for date fields to ensure updates
    $modal.on('input change', '.date-field, .date-operator, .date-value', updateQuery);

    // Initialize Select2 for the initial User Tag select if present
    if ($('.select2-tags-builder').length) {
        const $initialSelect = $('.select2-tags-builder');
        $initialSelect.select2({
            allowClear: true,
            width: '100%',
            placeholder: "Select a tag...",
            dropdownParent: $('#queryBuilderModal')
        });

        // Attach Select2 specific listeners
        $initialSelect.on('select2:select select2:unselect', function (e) {
           updateQuery({ fieldType: 'userTag', value: $(this).val() });
        });
    }

    // Initialize Select2 for the initial Project select if present
    if ($('.select2-project-builder').length) {
      const $initialSelect = $('.select2-project-builder');
      $initialSelect.select2({
          allowClear: true,
          width: '100%',
          placeholder: "Select a project...",
          dropdownParent: $('#queryBuilderModal')
      });

      // Attach Select2 specific listeners
      $initialSelect.on('select2:select select2:unselect', function (e) {
         updateQuery({ fieldType: 'project', value: $(this).val() });
      });
    }

    // Add filter buttons
    let filterCounts = { vendor: 1, product: 1 };
    $modal.on('click', '.add-filter', function() {
        const targetSelector = $(this).data('target');
        const fieldType = $(this).data('field');

        if (!filterCounts.hasOwnProperty(fieldType)) {
            console.warn("Attempted to add filter for unsupported type:", fieldType);
            return;
        }

        filterCounts[fieldType]++;

        const newFilterId = `query-builder-${fieldType}-${filterCounts[fieldType]}`;
        const placeholder = (fieldType === 'vendor' ? 'e.g., apache' : 'e.g., log4j');
        const newFilterHtml = `            <div class="form-group row filter-group mt-2" style="margin-top: 5px;">
                <div class="col-sm-2"></div>
                <div class="col-sm-9">
                    <input type="text" class="form-control query-builder-input" id="${newFilterId}" data-field="${fieldType}" placeholder="${placeholder}">
                </div>
                <div class="col-sm-1">
                    <button type="button" class="btn btn-danger btn-sm remove-filter" title="Remove this filter"><i class="fa fa-minus"></i></button>
                </div>
            </div>`;

        const $newElement = $(newFilterHtml);
        $modal.find(targetSelector).append($newElement);
    });

    // Remove filter buttons
    $modal.on('click', '.remove-filter', function() {
        $(this).closest('.filter-group').remove();
        updateQuery();
    });

    // Reset button
    $modal.on('click', '#reset-query-builder', function() {
        $builder.find('.query-builder-input[type="text"], .query-builder-input[type="number"]').val('');
        $builder.find('select.query-builder-input').each(function() {
             const defaultSelected = $(this).find('option[selected]').val();
             if (defaultSelected) {
                 $(this).val(defaultSelected);
             } else {
                 $(this).prop('selectedIndex', 0);
             }
        });

        // Reset KEV checkbox
        $builder.find('#query-builder-kev').prop('checked', false);

        // Reset EPSS fields
        $builder.find('.epss-operator').prop('selectedIndex', 0);
        $builder.find('.epss-score').val('');

        // Reset Date fields
        $builder.find('.date-field').val('created');
        $builder.find('.date-operator').val('>=');
        $builder.find('.date-value').val('');

        // Remove added filters, keeping the first one
         ['vendor', 'product'].forEach(fieldType => {
             const filterContainer = $builder.find(`#${fieldType}-filters`);
             if (filterContainer.length) {
                filterContainer.find('.filter-group:not(:first)').remove();
                filterContainer.find('.filter-group:first .query-builder-input').val('');
             }
         });
         // Reset the UserTag filter
         const userTagSelect = $builder.find('select.select2-tags-builder[data-field="userTag"]');
         if (userTagSelect.length) {
            userTagSelect.val(null).trigger('change');
         }
         // Reset the Project filter
         const projectSelect = $builder.find('select.select2-project-builder[data-field="project"]');
         if (projectSelect.length) {
            projectSelect.val(null).trigger('change');
         }

        // Reset the modal display field
        $modalQueryDisplay.text(queryDisplayPlaceholder).addClass('text-muted');
        updateQuery();
    });

    // Reset builder fields every time the modal is shown
    $modal.on('show.bs.modal', function () {
        $modal.find('#reset-query-builder').trigger('click');
        filterCounts = { vendor: 1, product: 1 };
    });

    // Apply Query button
    $modal.on('click', '#apply-modal-query', function() {
        const query = $modalQueryDisplay.text();
        if (query && query.trim() !== '' && query !== queryDisplayPlaceholder) {
            const searchUrl = `${CVES_URL}?q=${encodeURIComponent(query)}`;
            window.location.href = searchUrl;
        }
    });
  }

  /*
   CVE Tracking
  */
  (function() {
    // Constants
    const TRACKER_CHECK_HTML = '<span class="opencve-tracker-menu-item-check" aria-hidden="true"><i class="fa fa-check"></i></span>';

    const STATUS_ORDER = [
        'to_evaluate',
        'pending_review',
        'analysis_in_progress',
        'remediation_in_progress',
        'evaluated',
        'resolved',
        'not_applicable',
        'risk_accepted'
    ];

    let currentTippy = null;

    // Helper functions
    function findAssignableMember(projectName, assigneeId) {
        if (!assigneeId) return null;
        return getAssignableMembers(projectName).find(function(member) {
            return String(member.id) === String(assigneeId);
        }) || null;
    }

    function trackerStatusDotHtml(statusKey) {
        const key = statusKey ? statusKey : 'empty';
        return '<span class="opencve-tracker-status-dot opencve-tracker-status-dot--' + key + '" aria-hidden="true"></span>';
    }

    function statusChoiceForKey(statusKey) {
        const choices = (window.cveTrackingData && window.cveTrackingData.statusChoices) || [];
        return choices.find(function(choice) {
            return choice.key === statusKey;
        });
    }

    function statusDotClassSuffix(statusKey) {
        if (!statusKey || !statusChoiceForKey(statusKey)) {
            return 'empty';
        }
        return statusKey;
    }

    function statusDisplayLabel(statusKey, fallbackLabel) {
        if (!statusKey) {
            return 'No status';
        }
        const choice = statusChoiceForKey(statusKey);
        if (choice && choice.label) {
            return choice.label;
        }
        return fallbackLabel || 'No status';
    }

    function setTrackerStatusDotElement(dot, statusKey) {
        const suffix = statusDotClassSuffix(statusKey);
        dot.className = 'opencve-tracker-status-dot opencve-tracker-status-dot--' + suffix;
        dot.setAttribute('aria-hidden', 'true');
    }

    function setTrackerAssigneeLeading(leading, assigneeId, projectName) {
        leading.replaceChildren();
        const member = findAssignableMember(projectName, assigneeId);
        if (!assigneeId || !member) {
            const icon = document.createElement('i');
            icon.className = 'fa fa-user-o opencve-tracker-select-icon';
            icon.setAttribute('aria-hidden', 'true');
            leading.appendChild(icon);
            return;
        }
        const img = document.createElement('img');
        img.className = 'opencve-tracker-select-avatar';
        img.setAttribute('src', member.gravatarUrl || '');
        img.setAttribute('alt', '');
        img.setAttribute('width', '20');
        img.setAttribute('height', '20');
        leading.appendChild(img);
    }

    function ensureTrackerSelectLabel(badge) {
        let labelEl = badge.querySelector('.opencve-tracker-select-label');
        if (labelEl) {
            return labelEl;
        }
        labelEl = document.createElement('span');
        labelEl.className = 'opencve-tracker-select-label';
        const chevron = badge.querySelector('.opencve-tracker-select-chevron');
        if (chevron) {
            badge.insertBefore(labelEl, chevron);
        } else {
            badge.appendChild(labelEl);
        }
        return labelEl;
    }

    function trackerMenuItemCheck(isSelected) {
        return isSelected ? TRACKER_CHECK_HTML : '<span class="opencve-tracker-menu-item-check" aria-hidden="true"></span>';
    }

    function sortStatuses(statuses) {
        return statuses.slice().sort(function(a, b) {
            const indexA = STATUS_ORDER.indexOf(a.key);
            const indexB = STATUS_ORDER.indexOf(b.key);
            if (indexA === -1) return 1;
            if (indexB === -1) return -1;
            return indexA - indexB;
        });
    }

    function getUrl(action, projectName, orgName) {
        const endpoint = action === 'assign' ? 'assign-cve-user' : 'update-cve-status';
        return `/org/${orgName}/projects/${projectName}/${endpoint}`;
    }

    function getBadgeSelector(cveId, projectName, badgeType) {
        if (projectName) {
            return `[data-cve-id="${cveId}"][data-project-name="${projectName}"].editable-${badgeType}`;
        }
        return `[data-cve-id="${cveId}"].editable-${badgeType}`;
    }

    function getAnimationTarget(cveId, projectName) {
        const badge = document.querySelector(`[data-cve-id="${cveId}"]${projectName ? `[data-project-name="${projectName}"]` : ''}`);
        if (!badge) return null;

        // Try to find parent row or project-assignment-item
        return badge.closest('tr') || badge.closest('.project-assignment-item');
    }

    // Menu creation functions
    function getAssignableMembers(projectName) {
        const data = window.cveTrackingData || {};
        if (data.assignableMembersByProject && projectName) {
            return data.assignableMembersByProject[projectName] || [];
        }
        return data.organizationMembers || [];
    }

    function createAssigneeMenu(cveId, currentAssigneeId, projectName, orgName) {
        const members = getAssignableMembers(projectName);
        let menuHtml = '<div class="floating-menu opencve-tracker-menu">';

        const isUnassigned = !currentAssigneeId || currentAssigneeId === '';
        const baseAttrs = `data-cve-id="${cveId}" data-assignee-id=""`;
        const attrs = projectName ? `${baseAttrs} data-project-name="${projectName}" data-org-name="${orgName || ''}"` : baseAttrs;

        menuHtml += `<button type="button" class="floating-menu-item opencve-tracker-menu-item unassign ${isUnassigned ? 'selected' : ''}" ${attrs}>
                        <span class="opencve-tracker-menu-item-main">
                            <i class="fa fa-user-o opencve-tracker-select-icon" aria-hidden="true"></i>
                            <span class="opencve-tracker-menu-item-label">Unassigned</span>
                        </span>
                        ${trackerMenuItemCheck(isUnassigned)}
                     </button>`;

        members.forEach(function(member) {
            const isSelected = String(member.id) === String(currentAssigneeId);
            const baseAttrs = `data-cve-id="${cveId}" data-assignee-id="${member.id}"`;
            const attrs = projectName ? `${baseAttrs} data-project-name="${projectName}" data-org-name="${orgName || ''}"` : baseAttrs;
            const displayLabel = member.email || member.username;
            const avatarUrl = member.gravatarUrl || '';

            menuHtml += `<button type="button" class="floating-menu-item opencve-tracker-menu-item ${isSelected ? 'selected' : ''}" ${attrs}>
                            <span class="opencve-tracker-menu-item-main">
                                <img class="opencve-tracker-select-avatar" src="${avatarUrl}" alt="" width="20" height="20">
                                <span class="opencve-tracker-menu-item-label">${sanitizeText(displayLabel)}</span>
                            </span>
                            ${trackerMenuItemCheck(isSelected)}
                         </button>`;
        });

        menuHtml += '</div>';
        return menuHtml;
    }

    function createStatusMenu(cveId, currentStatus, projectName, orgName) {
        const statuses = window.cveTrackingData.statusChoices;
        const sortedStatuses = sortStatuses(statuses);

        let menuHtml = '<div class="floating-menu opencve-tracker-menu">';

        const isNoStatus = !currentStatus || currentStatus === '';
        const baseAttrs = `data-cve-id="${cveId}" data-status=""`;
        const attrs = projectName ? `${baseAttrs} data-project-name="${projectName}" data-org-name="${orgName || ''}"` : baseAttrs;

        menuHtml += `<button type="button" class="floating-menu-item opencve-tracker-menu-item ${isNoStatus ? 'selected' : ''}" ${attrs}>
                        <span class="opencve-tracker-menu-item-main">
                            ${trackerStatusDotHtml('')}
                            <span class="opencve-tracker-menu-item-label">No status</span>
                        </span>
                        ${trackerMenuItemCheck(isNoStatus)}
                     </button>`;

        sortedStatuses.forEach(function(status) {
            const isSelected = status.key === currentStatus;
            const baseAttrs = `data-cve-id="${cveId}" data-status="${status.key}"`;
            const attrs = projectName ? `${baseAttrs} data-project-name="${projectName}" data-org-name="${orgName || ''}"` : baseAttrs;

            menuHtml += `<button type="button" class="floating-menu-item opencve-tracker-menu-item ${isSelected ? 'selected' : ''}" ${attrs}>
                            <span class="opencve-tracker-menu-item-main">
                                ${trackerStatusDotHtml(status.key)}
                                <span class="opencve-tracker-menu-item-label">${sanitizeText(status.label)}</span>
                            </span>
                            ${trackerMenuItemCheck(isSelected)}
                         </button>`;
        });

        menuHtml += '</div>';
        return menuHtml;
    }

    // Badge update functions
    function updateAssigneeBadge(cveId, assigneeId, assigneeUsername, projectName, orgName) {
        const badge = document.querySelector(getBadgeSelector(cveId, projectName, 'assignee'));
        if (!badge) return;

        badge.setAttribute('data-current-assignee', assigneeId || '');
        let leading = badge.querySelector('.opencve-tracker-select-leading');
        if (!leading) {
            leading = document.createElement('span');
            leading.className = 'opencve-tracker-select-leading';
            badge.insertBefore(leading, badge.firstChild);
        }
        setTrackerAssigneeLeading(leading, assigneeId, projectName);
        const labelEl = ensureTrackerSelectLabel(badge);
        labelEl.textContent = assigneeId && assigneeUsername ? assigneeUsername : 'Unassigned';
        badge.className = 'opencve-tracker-select opencve-tracker-select--assignee editable-assignee';

        if (badge._tippy) {
            badge._tippy.setContent(createAssigneeMenu(cveId, assigneeId, projectName, orgName));
        }
    }

    function updateStatusBadge(cveId, statusKey, statusLabel, projectName, orgName) {
        const badge = document.querySelector(getBadgeSelector(cveId, projectName, 'status'));
        if (!badge) return;

        const normalizedKey = statusKey && statusChoiceForKey(statusKey) ? statusKey : '';
        badge.setAttribute('data-current-status', normalizedKey);
        badge.setAttribute('data-status', normalizedKey || 'empty');

        let dot = badge.querySelector('.opencve-tracker-status-dot');
        if (!dot) {
            dot = document.createElement('span');
            badge.insertBefore(dot, badge.firstChild);
        }
        setTrackerStatusDotElement(dot, normalizedKey);

        const labelEl = ensureTrackerSelectLabel(badge);
        labelEl.textContent = statusDisplayLabel(normalizedKey, statusLabel);
        badge.className = 'opencve-tracker-select opencve-tracker-select--status editable-status';

        if (badge._tippy) {
            badge._tippy.setContent(createStatusMenu(cveId, normalizedKey, projectName, orgName));
        }
    }

    // API functions
    function assignUser(cveId, assigneeId, projectName, orgName) {
        if (currentTippy) {
            currentTippy.hide();
        }

        const data = {
            cve_id: cveId,
            assignee_id: assigneeId || null
        };

        const url = getUrl('assign', projectName, orgName);

        fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': csrftoken
            },
            body: JSON.stringify(data)
        })
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                updateAssigneeBadge(cveId, assigneeId, data.assignee_username, projectName, orgName);
            } else {
                console.error('Error: ' + data.error);
            }
        })
        .catch(error => {
            console.error('Error:', error);
        });
    }

    function updateStatus(cveId, status, projectName, orgName) {
        if (currentTippy) {
            currentTippy.hide();
        }

        const data = {
            cve_id: cveId,
            status: status
        };

        const url = getUrl('update', projectName, orgName);

        fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': csrftoken
            },
            body: JSON.stringify(data)
        })
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                updateStatusBadge(cveId, status, data.status, projectName, orgName);
            } else {
                console.error('Error: ' + data.error);
            }
        })
        .catch(error => {
            console.error('An error occurred while updating the status:', error);
        });
    }

    // Initialize badges
    if (window.cveTrackingData) {
        // Initialize assignee badges
        document.querySelectorAll('.editable-assignee').forEach(function(badge) {
            const cveId = badge.getAttribute('data-cve-id');
            const projectName = badge.getAttribute('data-project-name');
            const orgName = badge.getAttribute('data-org-name');
            const currentAssigneeId = badge.getAttribute('data-current-assignee');

            tippy(badge, {
                content: createAssigneeMenu(cveId, currentAssigneeId, projectName, orgName),
                allowHTML: true,
                interactive: true,
                trigger: 'click',
                placement: 'bottom-start',
                animation: 'shift-away',
                theme: 'light-border',
                maxWidth: 280,
                appendTo: function() { return document.body; },
                onShow(instance) {
                    if (currentTippy && currentTippy !== instance) {
                        currentTippy.hide();
                    }
                    currentTippy = instance;
                },
                onHide() {
                    currentTippy = null;
                }
            });
        });

        // Initialize status badges
        document.querySelectorAll('.editable-status').forEach(function(badge) {
            const cveId = badge.getAttribute('data-cve-id');
            const projectName = badge.getAttribute('data-project-name');
            const orgName = badge.getAttribute('data-org-name');
            const currentStatus = badge.getAttribute('data-current-status');

            tippy(badge, {
                content: createStatusMenu(cveId, currentStatus, projectName, orgName),
                allowHTML: true,
                interactive: true,
                trigger: 'click',
                placement: 'bottom-start',
                animation: 'shift-away',
                theme: 'light-border',
                maxWidth: 280,
                appendTo: function() { return document.body; },
                onShow(instance) {
                    if (currentTippy && currentTippy !== instance) {
                        currentTippy.hide();
                    }
                    currentTippy = instance;
                },
                onHide() {
                    currentTippy = null;
                }
            });
        });

        // Event delegation for menu items
        $(document).on('click', '.floating-menu-item', function(event) {
            const menuItem = $(this)[0];
            const cveId = menuItem.getAttribute('data-cve-id');
            const projectName = menuItem.getAttribute('data-project-name');
            const orgName = menuItem.getAttribute('data-org-name');

            if (menuItem.hasAttribute('data-assignee-id')) {
                const assigneeId = menuItem.getAttribute('data-assignee-id');
                assignUser(cveId, assigneeId, projectName, orgName);
            } else if (menuItem.hasAttribute('data-status')) {
                const status = menuItem.getAttribute('data-status');
                updateStatus(cveId, status, projectName, orgName);
            }

            event.preventDefault();
            event.stopPropagation();
        });

        // Auto-fill query field when a view is selected
        if (window.cveTrackingData && window.cveTrackingData.views) {
            $('#id_view').on('select2:select select2:clear', function(e) {
                const selectedViewId = $(this).val();
                const queryInput = $('#id_query');

                if (selectedViewId) {
                    const selectedView = window.cveTrackingData.views.find(function(view) {
                        return view.id === selectedViewId;
                    });
                    if (selectedView) {
                        queryInput.val(selectedView.query);
                    }
                } else {
                    queryInput.val('');
                }
            });
        }
    }
  })();

  /*
   CVE Project Comments
  */
  (function() {
    function getCommentsUrl(orgName, projectName) {
      return `/org/${orgName}/projects/${projectName}/create-cve-comment`;
    }
    function getUpdateCommentUrl(orgName, projectName) {
      return `/org/${orgName}/projects/${projectName}/update-cve-comment`;
    }
    function getDeleteCommentUrl(orgName, projectName) {
      return `/org/${orgName}/projects/${projectName}/delete-cve-comment`;
    }

    function updateCommentCount(projectName, delta) {
      var $count = $('.project-comments-header[data-project-name="' + projectName + '"] .project-comments-count').first();
      var $tabCount = $('.opencve-cve-tracking-tab-comment-count[data-project-name="' + projectName + '"] .opencve-cve-tracking-tab-comment-count-num').first();
      var current = parseInt(($count.text().match(/^\s*(\d+)/) || [0, 0])[1], 10) || 0;
      var next = Math.max(0, current + delta);
      if ($count.length) {
        if ($count.hasClass('opencve-cve-tracking-comments-badge')) {
          $count.text(next);
        } else if (next === 0) {
          $count.text('No comments yet');
        } else {
          $count.text(next + ' comment' + (next === 1 ? '' : 's'));
        }
      }
      if ($tabCount.length) {
        $tabCount.text(next);
      }
    }

    function setEditedIndicator($item, isEdited) {
      var $meta = $item.children('.project-comment-card').first().children('.project-comment-meta').first();
      var $date = $meta.find('.project-comment-date').first();
      var $badge = $meta.find('.project-comment-edited').first();
      if (isEdited) {
        if (!$badge.length) {
          $badge = $('<span class="project-comment-edited">(edited)</span>');
          $date.after($badge);
        }
      } else {
        $badge.remove();
      }
    }

    function buildCommentHtml(comment, options) {
      options = options || {};
      var author = sanitizeText(comment.author || '');
      var body = sanitizeText(comment.body || '');
      var createdAt = sanitizeText(comment.created_at || '');
      var edited = !!comment.edited;
      var displayAt = sanitizeText(comment.display_at || createdAt);
      var isReply = !!options.isReply;
      var projectName = sanitizeText(options.projectName || '');

      var itemClass = isReply ? 'project-comment-item project-comment-reply' : 'project-comment-item';

      var html = '<li class="' + itemClass + '"' +
        (comment.id ? ' data-comment-id="' + sanitizeText(comment.id) + '"' : '') +
        (projectName ? ' data-project-name="' + projectName + '"' : '') +
        '>' +
        '<div class="project-comment-card">' +
        '<div class="project-comment-meta">' +
        '<div class="project-comment-meta-left">' +
        '<strong>' + author + '</strong>' +
        '<span class="text-muted project-comment-date">' + displayAt + '</span>' +
        (edited ? '<span class="project-comment-edited">(edited)</span>' : '') +
        '</div>' +
        '<div class="project-comment-actions">' +
          '<button type="button" class="project-comment-action-btn project-comment-edit-btn" title="Edit"><i class="fa fa-pencil"></i></button>' +
          '<button type="button" class="project-comment-action-btn project-comment-delete-btn" title="Delete"><i class="fa fa-trash"></i></button>' +
        '</div>' +
        '</div>' +
        '<div class="project-comment-body">' + body.replace(/\n/g, '<br>') + '</div>' +
        '</div>';

      if (!isReply) {
        html += '<button type="button" class="btn btn-link btn-xs project-comment-reply-toggle" ' +
          'data-comment-id="' + sanitizeText(comment.id || '') + '" ' +
          'data-project-name="' + sanitizeText(options.projectName || '') + '">Reply</button>';
      }

      html +=
        '</li>';
      return html;
    }

    function initProjectCommentForms() {
      var $forms = $('.project-comment-form');
      if (!$forms.length) return;

      $forms.on('submit', function(e) {
        e.preventDefault();

        var $form = $(this);
        var projectName = $form.data('project-name');
        var orgName = $form.data('org-name');
        var cveId = $form.data('cve-id');
        var $textarea = $form.find('.project-comment-textarea');
        var body = ($textarea.val() || '').trim();
        var $list = $('.project-comments-list[data-project-name="' + projectName + '"]');

        if (!body) {
          return;
        }

        var payload = {
          cve_id: cveId,
          body: body
        };

        fetch(getCommentsUrl(orgName, projectName), {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': csrftoken
          },
          body: JSON.stringify(payload)
        })
          .then(function(response) { return response.json(); })
          .then(function(data) {
            if (!data.success) {
              return;
            }

            $textarea.val('');
            $list.find('.project-comment-empty').remove();

            var commentHtml = buildCommentHtml(data.comment, { projectName: projectName });
            $list.append(commentHtml);
            updateCommentCount(projectName, 1);

            // Ensure a reply form exists for this new root comment so Reply works immediately
            var selector = '.project-comment-item[data-comment-id="' + data.comment.id + '"]';
            var $newItem = $list.find(selector).first();
            if ($newItem.length) {
              var existingForm = $newItem.find('.project-comment-reply-form').length > 0;
              if (!existingForm) {
                var replyFormHtml =
                  '<form class="project-comment-reply-form" ' +
                  'data-project-name="' + projectName + '" ' +
                  'data-org-name="' + orgName + '" ' +
                  'data-cve-id="' + cveId + '" ' +
                  'data-parent-id="' + data.comment.id + '" ' +
                  'style="display: none;">' +
                    '<div class="project-comment-input">' +
                      '<label class="sr-only" for="reply-' + data.comment.id + '">Reply</label>' +
                      '<textarea id="reply-' + data.comment.id + '" ' +
                               'class="form-control project-comment-reply-textarea" ' +
                               'rows="1" ' +
                               'placeholder="Reply to this comment..."></textarea>' +
                      '<button type="submit" class="btn btn-default btn-xs project-comment-send-btn" title="Reply">' +
                        '<i class="fa fa-paper-plane"></i>' +
                      '</button>' +
                    '</div>' +
                  '</form>';

                // Insert reply form just after the reply toggle button
                var $replyToggle = $newItem.find('.project-comment-reply-toggle').first();
                if ($replyToggle.length) {
                  $replyToggle.after(replyFormHtml);
                } else {
                  $newItem.append(replyFormHtml);
                }
              }
            }

          })
          .catch(function() {});
      });
    }

    function initReplyForms() {
      // Toggle reply form
      $(document).on('click', '.project-comment-reply-toggle', function() {
        var $btn = $(this);
        var commentId = $btn.data('comment-id');
        var projectName = $btn.data('project-name');
        var $item = $('.project-comment-item[data-comment-id="' + commentId + '"][data-project-name="' + projectName + '"]');
        if (!$item.length) {
          $item = $('.project-comment-item[data-comment-id="' + commentId + '"]');
        }
        var $form = $item.find('.project-comment-reply-form').first();
        if ($form.length) {
          $form.toggle();
          if ($form.is(':visible')) {
            $form.find('.project-comment-reply-textarea').focus();
          }
        }
      });

      // Submit reply form
      $(document).on('submit', '.project-comment-reply-form', function(e) {
        e.preventDefault();

        var $form = $(this);
        var projectName = $form.data('project-name');
        var orgName = $form.data('org-name');
        var cveId = $form.data('cve-id');
        var parentId = $form.data('parent-id');
        var $textarea = $form.find('.project-comment-reply-textarea');
        var body = ($textarea.val() || '').trim();

        if (!body) {
          return;
        }

        var payload = {
          cve_id: cveId,
          body: body,
          parent_id: parentId
        };

        fetch(getCommentsUrl(orgName, projectName), {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': csrftoken
          },
          body: JSON.stringify(payload)
        })
          .then(function(response) { return response.json(); })
          .then(function(data) {
            if (!data.success) {
              return;
            }

            $textarea.val('');

            var replyHtml = buildCommentHtml(data.comment, { isReply: true, projectName: projectName });
            var $rootItem = $('.project-comment-item[data-comment-id="' + data.comment.parent_id + '"]');
            var $repliesList = $rootItem.find('.project-comment-replies').first();
            if (!$repliesList.length) {
              $repliesList = $('<ul class="project-comment-replies"></ul>');
              var $replyToggle = $rootItem.find('.project-comment-reply-toggle').first();
              if ($replyToggle.length) {
                $repliesList.insertBefore($replyToggle);
              } else {
                $rootItem.append($repliesList);
              }
            }
            $repliesList.append(replyHtml);
            updateCommentCount(projectName, 1);

            $form.hide();
          })
          .catch(function() {});
      });
    }

    function initEditDelete() {
      var pendingDelete = null;

      $(document).off('click', '#confirm-delete-comment').on('click', '#confirm-delete-comment', function() {
        if (!pendingDelete) return;

        var payload = pendingDelete;
        pendingDelete = null;

        $('#modal-delete-comment').modal('hide');

        fetch(getDeleteCommentUrl(payload.orgName, payload.projectName), {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': csrftoken
          },
          body: JSON.stringify({ cve_id: payload.cveId, comment_id: payload.commentId })
        })
          .then(function(r) { return r.json(); })
          .then(function(data) {
            if (!data.success) return;
            payload.$item.remove();
            updateCommentCount(payload.projectName, -payload.removedCount);
          })
          .catch(function() {});
      });

      $(document).on('click', '.project-comment-edit-btn', function() {
        var $btn = $(this);
        var $item = $btn.closest('.project-comment-item');
        var commentId = $item.data('comment-id');
        var projectName = $item.data('project-name') || $btn.closest('.project-comments').find('.project-comments-header').data('project-name');
        var orgName = $('.project-comment-form[data-project-name="' + projectName + '"]').data('org-name');
        var cveId = $('.project-comment-form[data-project-name="' + projectName + '"]').data('cve-id');

        if ($item.hasClass('is-editing')) return;
        $item.addClass('is-editing');

        var $body = $item.find('.project-comment-body').first();
        var originalText = $body.text().trim();

        var inputHtml =
          '<form class="project-comment-edit-form" data-comment-id="' + sanitizeText(commentId) + '">' +
            '<div class="project-comment-input">' +
              '<textarea class="form-control project-comment-edit-textarea" rows="2"></textarea>' +
              '<button type="submit" class="btn btn-default btn-xs project-comment-send-btn" title="Send">' +
                '<i class="fa fa-paper-plane"></i>' +
              '</button>' +
            '</div>' +
          '</form>';

        $body.hide();
        $body.after(inputHtml);
        $item.find('.project-comment-edit-textarea').val(originalText).focus();

        $item.find('.project-comment-edit-form').on('submit', function(e) {
          e.preventDefault();
          var body = ($item.find('.project-comment-edit-textarea').val() || '').trim();
          if (!body) return;

          fetch(getUpdateCommentUrl(orgName, projectName), {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-CSRFToken': csrftoken
            },
            body: JSON.stringify({ cve_id: cveId, comment_id: commentId, body: body })
          })
            .then(function(r) { return r.json(); })
            .then(function(data) {
              if (!data.success) return;
              $body.html(sanitizeText(data.comment.body).replace(/\n/g, '<br>'));
              setEditedIndicator($item, !!data.comment.edited);
              $item.find('.project-comment-edit-form').remove();
              $body.show();
              $item.removeClass('is-editing');
            })
            .catch(function() {});
        });
      });

      $(document).on('click', '.project-comment-delete-btn', function() {
        var $btn = $(this);
        var $item = $btn.closest('.project-comment-item');
        var commentId = $item.data('comment-id');
        var projectName = $item.data('project-name') || $btn.closest('.project-comments').find('.project-comments-header').data('project-name');
        var orgName = $('.project-comment-form[data-project-name="' + projectName + '"]').data('org-name');
        var cveId = $('.project-comment-form[data-project-name="' + projectName + '"]').data('cve-id');

        // Compute how many comments will disappear from UI (root + replies)
        var removedCount = 1;
        if (!$item.hasClass('project-comment-reply')) {
          removedCount += $item.find('.project-comment-reply').length;
        }

        pendingDelete = {
          $item: $item,
          commentId: commentId,
          projectName: projectName,
          orgName: orgName,
          cveId: cveId,
          removedCount: removedCount
        };

        $('#modal-delete-comment').modal('show');
      });
    }

    function initCommentsToggle() {
      $(document).on('click', '.project-comments-header, .project-comments-toggle', function(e) {
        // Avoid double handling when clicking directly on the button
        if ($(e.target).closest('.project-comments-toggle').length && !$(this).hasClass('project-comments-toggle')) {
          return;
        }

        var $header = $(this).closest('.project-comments-header');
        var projectName = $header.data('project-name');
        var $container = $header.closest('.project-comments');
        var $body = $container.find('.project-comments-body[data-project-name="' + projectName + '"]').first();
        var $toggle = $container.find('.project-comments-toggle[data-project-name="' + projectName + '"]').first();

        var isCollapsed = $body.hasClass('is-collapsed');
        if (isCollapsed) {
          $body.removeClass('is-collapsed');
          $toggle.attr('aria-expanded', 'true');
          $toggle.find('i').removeClass('fa-plus').addClass('fa-minus');
        } else {
          $body.addClass('is-collapsed');
          $toggle.attr('aria-expanded', 'false');
          $toggle.find('i').removeClass('fa-minus').addClass('fa-plus');
        }
      });
    }

    $(document).ready(function() {
      initProjectCommentForms();
      initReplyForms();
      initCommentsToggle();
      initEditDelete();
    });
  })();

  /*
   Vendor/Product Quick Subscription
  */
  if (window.vendorSubscriptionData && window.vendorSubscriptionData.projects.length > 0) {
    let currentSubscriptionTippy = null;

    function createProjectMenu(vendorId, vendorName, productId, productName) {
        const projects = window.vendorSubscriptionData.projects;
        const objType = productId ? 'product' : 'vendor';
        const objId = productId || vendorId;
        const objName = productId ? `${vendorName}$PRODUCT$${productName}` : vendorName;

        let menuHtml = '<div class="floating-menu">';
        menuHtml += '<div class="floating-menu-title">Select a project</div>';

        projects.forEach(function(project) {
            let isSubscribed = false;
            if (objType === 'vendor') {
                isSubscribed = project.subscriptions.vendors.indexOf(vendorName) !== -1;
            } else {
                isSubscribed = project.subscriptions.products.indexOf(objName) !== -1;
            }

            const action = isSubscribed ? 'unsubscribe' : 'subscribe';
            const actionLabel = isSubscribed ? 'Unsubscribe' : 'Subscribe';
            const iconClass = isSubscribed ? 'fa-bell' : 'fa-bell-o';

            menuHtml += `<button class="floating-menu-item ${isSubscribed ? 'selected' : ''}"
                                data-action="${action}"
                                data-obj-type="${objType}"
                                data-obj-id="${objId}"
                                data-project-id="${project.id}">
                            <i class="fa ${iconClass}"></i> ${project.name} <span style="opacity: 0.6; font-size: 11px;">(${actionLabel})</span>
                         </button>`;
        });

        menuHtml += '</div>';
        return menuHtml;
    }

    // Initialize vendor subscription tippy
    document.querySelectorAll('.subscribe-vendor').forEach(function(element) {
        const vendorId = element.getAttribute('data-vendor-id');
        const vendorName = element.getAttribute('data-vendor-name');

        tippy(element, {
            content: createProjectMenu(vendorId, vendorName, null, null),
            allowHTML: true,
            interactive: true,
            trigger: 'click',
            placement: 'bottom-start',
            animation: 'shift-away',
            theme: 'light-border',
            maxWidth: 300,
            onShow(instance) {
                if (currentSubscriptionTippy && currentSubscriptionTippy !== instance) {
                    currentSubscriptionTippy.hide();
                }
                currentSubscriptionTippy = instance;
            },
            onHide() {
                currentSubscriptionTippy = null;
            }
        });
    });

    // Initialize product subscription tippy
    document.querySelectorAll('.subscribe-product').forEach(function(element) {
        const vendorId = element.getAttribute('data-vendor-id');
        const vendorName = element.getAttribute('data-vendor-name');
        const productId = element.getAttribute('data-product-id');
        const productName = element.getAttribute('data-product-name');

        tippy(element, {
            content: createProjectMenu(vendorId, vendorName, productId, productName),
            allowHTML: true,
            interactive: true,
            trigger: 'click',
            placement: 'bottom-start',
            animation: 'shift-away',
            theme: 'light-border',
            maxWidth: 300,
            onShow(instance) {
                if (currentSubscriptionTippy && currentSubscriptionTippy !== instance) {
                    currentSubscriptionTippy.hide();
                }
                currentSubscriptionTippy = instance;
            },
            onHide() {
                currentSubscriptionTippy = null;
            }
        });
    });

    // Event delegation for subscription menu items
    $(document).on('click', '.floating-menu-item[data-obj-type]', function(event) {
        const menuItem = $(this)[0];
        const action = menuItem.getAttribute('data-action');
        const objType = menuItem.getAttribute('data-obj-type');
        const objId = menuItem.getAttribute('data-obj-id');
        const projectId = menuItem.getAttribute('data-project-id');

        subscribeToVendorProduct(action, objType, objId, projectId);

        event.preventDefault();
        event.stopPropagation();
    });

    function subscribeToVendorProduct(action, objType, objId, projectId) {
        // Find the trigger element using the current tippy instance before hiding it
        let triggerElement = null;
        if (currentSubscriptionTippy && currentSubscriptionTippy.reference) {
            triggerElement = currentSubscriptionTippy.reference;
        } else {
            // Fallback: find by data attributes
            if (objType === 'vendor') {
                triggerElement = document.querySelector('.subscribe-vendor[data-vendor-id="' + objId + '"]');
            } else {
                triggerElement = document.querySelector('.subscribe-product[data-product-id="' + objId + '"]');
            }
        }

        if (!triggerElement) {
            console.error('Could not find trigger element');
            return;
        }

        const vendorName = triggerElement.getAttribute('data-vendor-name');
        const productId = triggerElement.getAttribute('data-product-id');
        const productName = triggerElement.getAttribute('data-product-name');

        // Store reference to triggerElement for use in success callback
        const buttonElement = triggerElement;

        // Hide tippy after getting the reference
        if (currentSubscriptionTippy) {
            currentSubscriptionTippy.hide();
        }

        $.ajax({
            url: window.vendorSubscriptionData.url,
            data: {
                'action': action,
                'obj_type': objType,
                'obj_id': objId,
                'project_id': projectId
            },
            dataType: 'json',
            type: 'POST',
            success: function(data) {
                if (data.status === 'ok') {
                    // Update the project subscription status in the data
                    const projects = window.vendorSubscriptionData.projects;
                    const project = projects.find(p => p.id === projectId);
                    if (project) {
                        if (objType === 'vendor') {
                            if (action === 'subscribe') {
                                if (project.subscriptions.vendors.indexOf(vendorName) === -1) {
                                    project.subscriptions.vendors.push(vendorName);
                                }
                            } else {
                                const index = project.subscriptions.vendors.indexOf(vendorName);
                                if (index !== -1) {
                                    project.subscriptions.vendors.splice(index, 1);
                                }
                            }
                        } else {
                            const objName = `${vendorName}$PRODUCT$${productName}`;
                            if (action === 'subscribe') {
                                if (project.subscriptions.products.indexOf(objName) === -1) {
                                    project.subscriptions.products.push(objName);
                                }
                            } else {
                                const index = project.subscriptions.products.indexOf(objName);
                                if (index !== -1) {
                                    project.subscriptions.products.splice(index, 1);
                                }
                            }
                        }
                    }

                    // Update the tippy content with the new subscription state
                    if (buttonElement && buttonElement._tippy) {
                        const vendorId = buttonElement.getAttribute('data-vendor-id');
                        buttonElement._tippy.setContent(createProjectMenu(vendorId, vendorName, productId, productName));
                    }

                    // Recalculate and update the subscription count in the button
                    if (buttonElement) {
                        const projects = window.vendorSubscriptionData.projects;
                        let count = 0;

                        if (objType === 'vendor') {
                            // Count how many projects have this vendor subscribed
                            projects.forEach(function(p) {
                                if (p.subscriptions.vendors.indexOf(vendorName) !== -1) {
                                    count++;
                                }
                            });
                        } else {
                            // Count how many projects have this product subscribed
                            const objName = `${vendorName}$PRODUCT$${productName}`;
                            projects.forEach(function(p) {
                                if (p.subscriptions.products.indexOf(objName) !== -1) {
                                    count++;
                                }
                            });
                        }

                        // Update button text with new count (label + compact count next to bell)
                        const iconElement = buttonElement.querySelector('i');
                        let buttonText;
                        let countHtml = '';
                        if (count > 0) {
                            buttonText = 'Subscribed (' + count + ')';
                            countHtml =
                                ' <span class="subscribe-btn-count">(' + count + ')</span>';
                        } else {
                            buttonText = 'Subscribe';
                        }

                        const humanizedVendor =
                            buttonElement.getAttribute('data-vendor-name-humanized') ||
                            buttonElement.getAttribute('data-vendor-name') ||
                            '';
                        const humanizedProduct = buttonElement.getAttribute('data-product-name-humanized');
                        let ariaLabel;
                        if (humanizedProduct) {
                            const plural = count === 1 ? '' : 's';
                            if (count > 0) {
                                ariaLabel =
                                    'Subscribed to ' +
                                    count +
                                    ' project' +
                                    plural +
                                    ' for ' +
                                    humanizedProduct;
                            } else {
                                ariaLabel = 'Subscribe ' + humanizedProduct + ' to projects';
                            }
                        } else {
                            const plural = count === 1 ? '' : 's';
                            if (count > 0) {
                                ariaLabel =
                                    'Subscribed to ' +
                                    count +
                                    ' project' +
                                    plural +
                                    ' for ' +
                                    humanizedVendor;
                            } else {
                                ariaLabel = 'Subscribe ' + humanizedVendor + ' to projects';
                            }
                        }
                        buttonElement.setAttribute('aria-label', ariaLabel);

                        if (iconElement) {
                            const iconClass = iconElement.className;
                            buttonElement.innerHTML =
                                '<i class="' +
                                iconClass +
                                '" aria-hidden="true"></i>' +
                                countHtml +
                                ' <span class="subscribe-btn-label">' +
                                buttonText +
                                '</span>';
                        } else {
                            buttonElement.innerHTML =
                                '<i class="fa fa-bell-o" aria-hidden="true"></i>' +
                                countHtml +
                                ' <span class="subscribe-btn-label">' +
                                buttonText +
                                '</span>';
                        }

                        // Add success flash effect
                        buttonElement.classList.add('subscribe-success');
                        setTimeout(function() {
                            buttonElement.classList.remove('subscribe-success');
                        }, 600);
                    }

                    document.dispatchEvent(new CustomEvent('opencve-subscriptions-layout-changed'));
                }
            },
            error: function(xhr, status, error) {
                console.error('Subscription error:', error);
            }
        });
    }
  }

  /*
   Subscriptions box: bell-only buttons for all rows when any product name is ellipsized,
   measured with full labels so layout stays stable (no viewport media query).
   */
  (function initSubscriptionsCompactLayout() {
    const box = document.getElementById('project-subscriptions-box');
    if (!box) {
      return;
    }

    const COMPACT_CLASS = 'subscriptions-compact-actions';

    function anyProductNameTruncated() {
      const nodes = box.querySelectorAll('.subscription-product-name-text');
      for (let i = 0; i < nodes.length; i++) {
        const el = nodes[i];
        if (el.scrollWidth > el.clientWidth + 1) {
          return true;
        }
      }
      return false;
    }

    function applySubscriptionsCompactLayout() {
      box.classList.remove(COMPACT_CLASS);
      if (anyProductNameTruncated()) {
        box.classList.add(COMPACT_CLASS);
      }
    }

    let rafId = null;
    function scheduleApply() {
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
      }
      rafId = requestAnimationFrame(function() {
        rafId = null;
        applySubscriptionsCompactLayout();
      });
    }

    let lastObservedWidth = box.getBoundingClientRect().width;
    function onSubscriptionsBoxResize() {
      const w = box.getBoundingClientRect().width;
      if (Math.abs(w - lastObservedWidth) < 0.5) {
        return;
      }
      lastObservedWidth = w;
      scheduleApply();
    }

    scheduleApply();
    document.addEventListener('opencve-subscriptions-layout-changed', scheduleApply);

    if (typeof ResizeObserver !== 'undefined') {
      const ro = new ResizeObserver(onSubscriptionsBoxResize);
      ro.observe(box);
    } else {
      window.addEventListener('resize', scheduleApply);
    }

    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(scheduleApply);
    }
  })();

  /*
   Bootstrap tooltip with full text only when content is ellipsized (CVE summary, subscriptions grid).
   */
  (function initOpencveEllipsisTooltips() {
    const configs = [
      {
        root: document.querySelector('.cve-summary-layout'),
        selector: '.js-cve-summary-truncate-tooltip',
        skipText: 'n/a',
      },
      {
        root: document.getElementById('project-subscriptions-box'),
        selector: '.subscription-vendor-name-text, .subscription-product-name-text',
        skipText: null,
      },
    ];

    const activeRoots = configs.map(function(c) {
      return c.root;
    }).filter(Boolean);

    if (!activeRoots.length) {
      return;
    }

    function applyTruncateTooltips() {
      configs.forEach(function(cfg) {
        if (!cfg.root) {
          return;
        }
        $(cfg.root)
          .find(cfg.selector)
          .each(function() {
            const $el = $(this);
            if ($el.data('bs.tooltip')) {
              $el.tooltip('destroy');
            }
            $el.removeAttr('data-toggle data-container title data-original-title');
            const el = this;
            if (el.scrollWidth > el.clientWidth + 1) {
              const text = $.trim($el.text());
              if (!text) {
                return;
              }
              if (cfg.skipText && text === cfg.skipText) {
                return;
              }
              $el.attr({
                'data-toggle': 'tooltip',
                'data-container': 'body',
                title: text,
              });
              $el.tooltip();
            }
          });
      });
    }

    let rafId = null;
    function scheduleApply() {
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
      }
      rafId = requestAnimationFrame(function() {
        rafId = null;
        applyTruncateTooltips();
      });
    }

    scheduleApply();
    window.addEventListener('resize', scheduleApply);
    document.addEventListener('opencve-subscriptions-layout-changed', scheduleApply);
    if (typeof ResizeObserver !== 'undefined') {
      const ro = new ResizeObserver(scheduleApply);
      activeRoots.forEach(function(root) {
        ro.observe(root);
      });
    }
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(scheduleApply);
    }
  })();

  // Audit logs: toggle inline detail row and chevron icon
  $('#table-audit-logs').on('click', 'tr.auditlog-row', function() {
    var $row = $(this);
    var entryId = $row.data('entry-id');
    var $detailRow = $('#auditlog-detail-' + entryId);
    var $chevron = $row.find('.auditlog-chevron');

    // Close other open details and reset their chevrons
    $('#table-audit-logs tr.auditlog-row').not($row).removeClass('auditlog-row-expanded');
    $('#table-audit-logs tr.auditlog-row').not($row).find('.auditlog-chevron')
      .removeClass('fa-chevron-up').addClass('fa-chevron-down');
    $('#table-audit-logs tr.auditlog-detail-row').not($detailRow).addClass('hidden');

    // Toggle current detail row and chevron
    if ($detailRow.hasClass('hidden')) {
      $detailRow.removeClass('hidden');
      $row.addClass('auditlog-row-expanded');
      $chevron.removeClass('fa-chevron-down').addClass('fa-chevron-up');
    } else {
      $detailRow.addClass('hidden');
      $row.removeClass('auditlog-row-expanded');
      $chevron.removeClass('fa-chevron-up').addClass('fa-chevron-down');
    }
  });

  // Copy token functionality
  $(document).on('click', '.copy-token-btn', function() {
    var $button = $(this);
    var $tokenInput = $('#new-token');
    var originalText = $button.text();
    var tokenValue = $tokenInput.val();

    // Use modern Clipboard API
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(tokenValue).then(function() {
        $button.text('Copied!');
        setTimeout(function() {
          $button.text(originalText);
        }, 2000);
      }).catch(function(err) {
        $button.text('Failed');
        setTimeout(function() {
          $button.text(originalText);
        }, 2000);
      });
    } else {
      // Fallback for older browsers
      $tokenInput.select();
      $tokenInput[0].setSelectionRange(0, 99999);
      try {
        document.execCommand('copy');
        $button.text('Copied!');
        setTimeout(function() {
          $button.text(originalText);
        }, 2000);
      } catch (err) {
        $button.text('Failed');
        setTimeout(function() {
          $button.text(originalText);
        }, 2000);
      }
    }
  });

  // Mitre affected products: "Show more" / "Show less"
  if ($('#mitre-affected-wrapper').length) {
    var $mitreWrapper = $('#mitre-affected-wrapper');
    var $mitreTable = $('#mitre-affected-table');
    var $mitreRows = $mitreTable.find('tbody > tr.mitre-affected-row');
    var mitreLimit = parseInt($mitreWrapper.data('initial-rows') || 5, 10);
    if ($mitreRows.length > mitreLimit) {
      $mitreRows.each(function(i) { if (i >= mitreLimit) { $(this).addClass('mitre-affected-row--overflow'); } });
      $mitreWrapper.addClass('mitre-collapsed');
      $('#mitre-affected-show-more-wrap').show();
    }
    $(document).on('click', '#mitre-affected-show-more-btn', function() {
      var $btn = $(this);
      if ($mitreWrapper.hasClass('mitre-collapsed')) {
        $mitreWrapper.removeClass('mitre-collapsed');
        $btn.attr({ 'aria-expanded': 'true', 'aria-label': 'Show less affected products' });
      } else {
        $mitreWrapper.addClass('mitre-collapsed');
        $btn.attr({ 'aria-expanded': 'false', 'aria-label': 'Show more affected products' });
      }
    });
  }

  // CVE detail: Metrics — single active tab across CVSS + KEV/EPSS/SSVC rows
  var $cveMetrics = $('#cve-metrics');
  if ($cveMetrics.length) {
    $cveMetrics.on('shown.bs.tab', '[data-toggle="tab"]', function(e) {
      $cveMetrics.find('.opencve-metrics-nav > li').removeClass('active');
      $(e.target).closest('li').addClass('active');
    });
  }

  // CVE detail: History — show entries older than the latest five
  var $cveHistoryList = $('#cve-history .cve-history-list');
  if ($cveHistoryList.length) {
    $cveHistoryList.on('click', '#cve-history-show-older', function(e) {
      e.preventDefault();
      $cveHistoryList.addClass('is-showing-all');
      $(this).closest('.cve-history-show-older-wrap').remove();
    });
  }

  // CVE detail: section tab nav (smooth in-page scroll + sticky bar shadow)
  var $cveSectionNav = $('.cve-detail-section-nav');
  var $cveSectionNavSticky = $('.cve-detail-section-nav-sticky');
  if ($cveSectionNav.length) {
    var getCveSectionScrollMargin = function() {
      if ($cveSectionNavSticky.length) {
        return $cveSectionNavSticky.outerHeight() + 8;
      }
      return 12;
    };

    if ($cveSectionNavSticky.length) {
      var $cveNavStickyPlaceholder = null;
      var $cveScrollRoots = $(window);
      var $layoutWrapper = $('.wrapper');
      if ($layoutWrapper.length) {
        $cveScrollRoots = $cveScrollRoots.add($layoutWrapper);
      }

      var syncCveStickyNavGeometry = function() {
        if (
          !$cveSectionNavSticky.hasClass('is-fixed') ||
          !$cveNavStickyPlaceholder ||
          !$cveNavStickyPlaceholder.length
        ) {
          return;
        }
        var $contentWrapper = $cveSectionNavSticky.closest('.content-wrapper');
        var anchorRect =
          $contentWrapper.length ?
            $contentWrapper[0].getBoundingClientRect() :
            $cveNavStickyPlaceholder[0].getBoundingClientRect();
        $cveSectionNavSticky.css({
          left: anchorRect.left,
          margin: 0,
          position: 'fixed',
          top: 0,
          width: anchorRect.width,
          zIndex: 820,
        });
      };

      var unfixCveStickyNav = function() {
        $cveSectionNavSticky.removeClass('is-fixed').css({
          left: '',
          margin: '',
          position: '',
          top: '',
          width: '',
          zIndex: '',
        });
        if ($cveNavStickyPlaceholder) {
          $cveNavStickyPlaceholder.remove();
          $cveNavStickyPlaceholder = null;
        }
      };

      var fixCveStickyNav = function() {
        if ($cveSectionNavSticky.hasClass('is-fixed')) {
          syncCveStickyNavGeometry();
          return;
        }
        var barHeight = $cveSectionNavSticky.outerHeight();
        $cveNavStickyPlaceholder = $(
          '<div class="cve-detail-section-nav-sticky-placeholder" aria-hidden="true"></div>'
        ).height(barHeight);
        $cveSectionNavSticky.before($cveNavStickyPlaceholder);
        $cveSectionNavSticky.addClass('is-fixed');
        syncCveStickyNavGeometry();
      };

      var updateCveStickyNav = function() {
        if ($cveSectionNavSticky.hasClass('is-fixed')) {
          if (
            $cveNavStickyPlaceholder &&
            $cveNavStickyPlaceholder[0].getBoundingClientRect().top > 0
          ) {
            unfixCveStickyNav();
          } else {
            syncCveStickyNavGeometry();
          }
          return;
        }
        if ($cveSectionNavSticky[0].getBoundingClientRect().top <= 0) {
          fixCveStickyNav();
        }
      };

      $cveScrollRoots.on('scroll.cveStickyNav', updateCveStickyNav);
      $(window).on('resize.cveStickyNav', syncCveStickyNavGeometry);
      $(document).on(
        'expanded.pushMenu collapsed.pushMenu transitionend.cveStickyNav',
        '.main-sidebar, .content-wrapper',
        syncCveStickyNavGeometry
      );
      $('.sidebar-toggle').on('click.cveStickyNav', function() {
        window.setTimeout(syncCveStickyNavGeometry, 350);
      });
      updateCveStickyNav();
    }

    var scrollToCveSection = function(targetEl) {
      var $target = $(targetEl);
      if (!$target.length) {
        return;
      }
      $('html, body').stop(true);
      var reduceMotion =
        window.matchMedia &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      if (targetEl.scrollIntoView) {
        targetEl.scrollIntoView({
          behavior: reduceMotion ? 'auto' : 'smooth',
          block: 'start',
        });
        if (!reduceMotion) {
          return;
        }
      }
      if (reduceMotion) {
        return;
      }
      $('html, body').animate(
        { scrollTop: $target.offset().top - getCveSectionScrollMargin() },
        450
      );
    };

    $cveSectionNav.on('click', '.cve-detail-section-nav-item', function(e) {
      var href = this.getAttribute('href');
      if (!href || href.charAt(0) !== '#') {
        return;
      }
      var $target = $(href);
      if (!$target.length) {
        return;
      }
      e.preventDefault();

      $cveSectionNav.find('.cve-detail-section-nav-item').removeClass('is-active');
      $(this).addClass('is-active');

      scrollToCveSection($target[0]);

      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, '', href);
      } else {
        window.location.hash = href.slice(1);
      }
    });
  }

  // CVE description: "Show more" if content is taller than collapsed max-height (7em)
  var $descWrapper = $('#cve-description-wrapper');
  var $descText = $('#cve-description-text');
  var $descSeeMore = $('#cve-description-see-more-wrap');
  var $descBtn = $('#cve-description-see-more-btn');
  if ($descWrapper.length && $descText.length) {
    var el = $descText[0];
    /** Avoid resetting to expanded during ResizeObserver after the user clicks "Show more". */
    var cveDescriptionUserExpanded = false;
    var measureCveDescriptionOverflow = function() {
      $descWrapper.addClass('cve-description--collapsed');
      void el.offsetHeight;
      var cs = getComputedStyle(el);
      var maxPx = parseFloat(cs.maxHeight);
      if (isNaN(maxPx) || cs.maxHeight === 'none') {
        maxPx = parseFloat(cs.fontSize) * 7;
      }
      el.style.maxHeight = 'none';
      el.style.overflow = 'visible';
      void el.offsetHeight;
      var h = el.scrollHeight;
      var lh = parseFloat(cs.lineHeight);
      if (isNaN(lh) || lh === 0) {
        lh = parseFloat(cs.fontSize) * 1.2;
      }
      for (var node = el.lastChild; node; ) {
        if (node.nodeName === 'BR') {
          h -= lh;
          node = node.previousSibling;
        } else if (node.nodeType === 3 && !node.textContent.trim()) {
          node = node.previousSibling;
        } else {
          break;
        }
      }
      if (h < 0) {
        h = 0;
      }
      el.style.removeProperty('max-height');
      el.style.removeProperty('overflow');
      void el.offsetHeight;
      if (h - maxPx > 2) {
        $descSeeMore.show();
        if (cveDescriptionUserExpanded) {
          $descWrapper.removeClass('cve-description--collapsed');
          $descBtn.attr({ 'aria-expanded': 'true', 'aria-label': 'Show less description' });
        } else {
          $descBtn.attr({ 'aria-expanded': 'false', 'aria-label': 'Show more description' });
        }
      } else {
        cveDescriptionUserExpanded = false;
        $descWrapper.removeClass('cve-description--collapsed');
        $descSeeMore.hide();
      }
    };
    measureCveDescriptionOverflow();
    var descResizeTimer;
    var descWrapperEl = $descWrapper[0];
    var descResizeObserver = null;
    var scheduleDescMeasure = function() {
      clearTimeout(descResizeTimer);
      descResizeTimer = setTimeout(function() {
        if (descResizeObserver) {
          descResizeObserver.unobserve(descWrapperEl);
        }
        measureCveDescriptionOverflow();
        if (descResizeObserver) {
          descResizeObserver.observe(descWrapperEl);
        }
      }, 150);
    };
    $(window).on('resize', scheduleDescMeasure);
    if (typeof ResizeObserver !== 'undefined') {
      descResizeObserver = new ResizeObserver(scheduleDescMeasure);
      descResizeObserver.observe(descWrapperEl);
    }
    $(document).on('click', '#cve-description-see-more-btn', function() {
      var $btn = $(this);
      if ($descWrapper.hasClass('cve-description--collapsed')) {
        cveDescriptionUserExpanded = true;
        $descWrapper.removeClass('cve-description--collapsed');
        $btn.attr({ 'aria-expanded': 'true', 'aria-label': 'Show less description' });
      } else {
        cveDescriptionUserExpanded = false;
        $descWrapper.addClass('cve-description--collapsed');
        $btn.attr({ 'aria-expanded': 'false', 'aria-label': 'Show more description' });
      }
    });
  }

  // Onboarding multi-step form
  if ($('#onboarding-form').length) {
    var $form = $('#onboarding-form');
    if (!$form.length) return;
    var searchUrl = $form.attr('data-onboarding-search-url');
    if (!searchUrl) return;

    var MAX_SUBSCRIPTIONS = 5;
    var selectedSubscriptions = new Set();
    var selectedLabels = new Map();
    var PRODUCT_SEP = '$PRODUCT$';

    function getDisplayLabel(value) {
      if (selectedLabels.has(value)) return selectedLabels.get(value);
      if (value.indexOf(PRODUCT_SEP) !== -1) {
        var parts = value.split(PRODUCT_SEP);
        return (parts[1] || '') + ' (' + (parts[0] || '') + ')';
      }
      return value + ' (vendor)';
    }

    function updateSelectedTags() {
      var $container = $('#onboarding-selected-tags');
      if (!$container.length) return;
      $container.empty().toggle(selectedSubscriptions.size > 0);
      $('#onboarding-selected-empty').toggle(selectedSubscriptions.size === 0);
      selectedSubscriptions.forEach(function(value) {
        var label = $('<span class="onboarding-selected-tag-label">').text(getDisplayLabel(value));
        var $tag = $('<span class="onboarding-selected-tag">')
          .append(label)
          .append(' ')
          .append($('<button type="button" class="onboarding-selected-tag-remove" aria-label="Remove">').text('×'));
        $tag.find('.onboarding-selected-tag-remove').on('click', function() {
          selectedSubscriptions.delete(value);
          selectedLabels.delete(value);
          $('#onboarding-search-results input[type="checkbox"]').each(function() {
            if ($(this).val() === value) $(this).prop('checked', false);
          });
          updateSelectedCount();
        });
        $container.append($tag);
      });
    }

    function showStep(step) {
      $('.onboarding-step-content').hide();
      $('#onboarding-step-' + step).show();
      $('.onboarding-stepper-step').each(function() {
        var n = parseInt($(this).data('step'), 10);
        $(this).removeClass('onboarding-stepper-step-active onboarding-stepper-step-completed');
        if (n < step) $(this).addClass('onboarding-stepper-step-completed');
        else if (n === step) $(this).addClass('onboarding-stepper-step-active');
      });
      $('.onboarding-stepper-connector').removeClass('onboarding-stepper-connector-active');
      $('.onboarding-stepper-connector').slice(0, step - 1).addClass('onboarding-stepper-connector-active');
    }

    function updateSelectedCount() {
      $('#onboarding-selected-count').text(selectedSubscriptions.size + ' / ' + MAX_SUBSCRIPTIONS + ' selected');
      $('#onboarding-next-2').toggle(selectedSubscriptions.size > 0);
      $('#onboarding-skip-2').toggle(selectedSubscriptions.size === 0);
      $('#onboarding-search-results input[type="checkbox"]').each(function() {
        var key = $(this).val();
        var disabled = !selectedSubscriptions.has(key) && selectedSubscriptions.size >= MAX_SUBSCRIPTIONS;
        $(this).prop('disabled', disabled);
        $(this).closest('.onboarding-result-row').toggleClass('onboarding-result-row-disabled', disabled);
      });
      updateSelectedTags();
    }

    function buildResultRow(value, label, title, meta, metaInline) {
      var $row = $('<div class="onboarding-result-row" role="checkbox">');
      var $cb = $('<input type="checkbox" class="onboarding-result-input" tabindex="-1">').val(value);
      $row.on('click', function() {
        if ($cb.prop('disabled')) return;
        $cb.prop('checked', !$cb.prop('checked')).trigger('change');
      });
      if (selectedSubscriptions.has(value)) $cb.prop('checked', true);
      $cb.on('change', function() {
        if (this.checked) {
          if (selectedSubscriptions.size >= MAX_SUBSCRIPTIONS) { $cb.prop('checked', false); return; }
          selectedSubscriptions.add(value);
          selectedLabels.set(value, label);
        } else {
          selectedSubscriptions.delete(value);
          selectedLabels.delete(value);
        }
        $row.attr('aria-checked', this.checked);
        updateSelectedCount();
      });
      $row.attr('aria-checked', $cb.prop('checked'));
      var $text = $('<span class="onboarding-result-text">')
        .append($('<span class="onboarding-result-name">').text(title));
      $text.append($('<span>').addClass(metaInline ? 'onboarding-result-meta-inline' : 'onboarding-result-meta').text(meta));
      return $row.append($cb).append('<span class="onboarding-result-check"></span>').append($text);
    }

    function syncHiddenSubscriptions() {
      $('#id_selected_subscriptions').val(JSON.stringify(Array.from(selectedSubscriptions)));
    }

    $('#onboarding-next-1').on('click', function() {
      var org = $('#id_organization').val().trim();
      var project = $('#id_project').val().trim();
      $('#onboarding-org-error, #onboarding-project-error').hide().text('');

      var hasError = false;
      if (!org) {
        $('#onboarding-org-error').text('This field is required.').show();
        hasError = true;
      }
      if (!project) {
        $('#onboarding-project-error').text('This field is required.').show();
        hasError = true;
      }
      if (!hasError) showStep(2);
    });

    $('#id_organization').on('input', function() {
      if ($(this).val().trim()) $('#onboarding-org-error').hide().text('');
    });
    $('#id_project').on('input', function() {
      if ($(this).val().trim()) $('#onboarding-project-error').hide().text('');
    });

    $('#onboarding-prev-2').on('click', function() { showStep(1); });
    $('.onboarding-next-2').on('click', function() {
      syncHiddenSubscriptions();
      showStep(3);
    });
    $('#onboarding-prev-3').on('click', function() { showStep(2); });

    // Prevent Enter from submitting the form unless we're on step 3 (final step)
    $form.on('submit', function(e) {
      if (!$('#onboarding-step-3').is(':visible')) {
        e.preventDefault();
        return false;
      }
    });

    $('#onboarding-search-q').on('keydown', function(e) {
      if (e.which !== 13) return;
      e.preventDefault();
      var q = $(this).val().trim();
      var $msg = $('#onboarding-search-empty-message');
      if (q) {
        $msg.hide().text('');
        $('#onboarding-search-btn').trigger('click');
      } else {
        $msg.text('Please enter text to search for vendors or products.').show();
      }
    });
    $('#onboarding-search-q').on('input', function() {
      $('#onboarding-search-empty-message').hide().text('');
    });

    $('.onboarding-search-example').on('click', function() {
      $('#onboarding-search-q').val($(this).data('query'));
      $('#onboarding-search-empty-message').hide().text('');
      $('#onboarding-search-btn').trigger('click');
    });

    $('#onboarding-search-btn').on('click', function() {
      var q = $('#onboarding-search-q').val().trim();
      var $vendorsList = $('#onboarding-search-results-vendors-list');
      var $productsList = $('#onboarding-search-results-products-list');
      var $vendorsBlock = $('#onboarding-search-results-vendors');
      var $productsBlock = $('#onboarding-search-results-products');
      var $emptyBlock = $('#onboarding-search-results-empty');

      if (!q) {
        $('#onboarding-search-empty-message').text('Please enter text to search for vendors or products.').show();
        return;
      }

      $('#onboarding-search-examples').hide();
      $('#onboarding-selected-empty').text('No vendor or product selected yet.');
      $('#onboarding-search-results').show();
      $emptyBlock.removeClass('text-danger').text('Loading...').show();
      $vendorsBlock.add($productsBlock).hide();
      $vendorsList.empty();
      $productsList.empty();

      $.getJSON(searchUrl, { q: q })
        .done(function(data) {
          $vendorsList.empty();
          $productsList.empty();

          $.each(data.vendors || [], function(_, v) {
            var label = v.human_name + ' (vendor)';
            $vendorsList.append(buildResultRow(v.name, label, v.human_name, 'All products from ' + v.human_name, false));
          });

          $.each(data.products || [], function(_, p) {
            var label = p.human_name + ' (' + p.vendor + ')';
            $productsList.append(buildResultRow(p.vendored_name, label, p.human_name, '(' + p.vendor + ')', true));
          });

          var hasVendors = data.vendors && data.vendors.length;
          var hasProducts = data.products && data.products.length;
          if (hasVendors || hasProducts) {
            $emptyBlock.hide();
            $vendorsBlock.toggle(!!hasVendors);
            $productsBlock.toggle(!!hasProducts);
          } else {
            $emptyBlock.text('No vendors or products found. Try another term.').show();
          }
          updateSelectedCount();
        })
        .fail(function() {
          $emptyBlock.addClass('text-danger').text('Search failed. Please try again.').show();
        });
    });

    function updateNotificationFields() {
      var enabled = $('#id_enable_notification').is(':checked');
      var channel = $('input[name="notification_type"]:checked').val() || 'email';
      var severity = $('input[name="severity"]:checked').val() || 'all';

      $('#onboarding-notification-fields').toggleClass('onboarding-notification-fields-disabled', !enabled);
      $('#onboarding-notification-fields').find('input').prop('disabled', !enabled);

      $('.onboarding-channel-option').each(function() {
        $(this).toggleClass('onboarding-channel-option-active', $(this).find('input').val() === channel);
      });
      $('.onboarding-channel-field').each(function() {
        var active = $(this).data('channel') === channel;
        $(this).toggle(active);
        $(this).find('input').prop('required', enabled && active);
      });

      $('#onboarding-custom-cvss').toggle(severity === 'custom');
      $('#id_custom_cvss_min').prop('required', enabled && severity === 'custom');
      $('#onboarding-severity-help').toggle(severity !== 'all');
    }
    $('#id_enable_notification, input[name="notification_type"], input[name="severity"]').on('change', updateNotificationFields);
    updateNotificationFields();

    // Restore selected subscriptions from form (e.g. after validation error)
    // Decode a minimal set of HTML entities without reinterpreting the string as HTML.
    // This avoids using $('<textarea>').html(...).text(), which can reintroduce XSS risks.
    function decodeHtmlEntities(str) {
      if (!str) return str;
      return str
        .replace(/&quot;/g, '"')
        .replace(/&#39;|&apos;/g, "'")
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&amp;/g, '&');
    }
    var initialSubscriptions = $form.attr('data-initial-subscriptions');
    if (initialSubscriptions) {
      var tmp = decodeHtmlEntities(initialSubscriptions);
      try {
        var arr = JSON.parse(tmp);
        if (Array.isArray(arr)) arr.forEach(function(k) { selectedSubscriptions.add(k); });
      } catch (e) {}
    }
    syncHiddenSubscriptions();
    updateSelectedCount();

    var step2Errors = $('#onboarding-step-2 .text-danger').not('.onboarding-search-empty-message').length;
    var step3Errors = $('#onboarding-step-3 .text-danger').length;
    if (step2Errors) showStep(2);
    else if (step3Errors) showStep(3);
    else showStep(1);
  }
});

/* Automation form: dynamic conditions and actions (create/edit automation) */
$(document).ready(function() {
  if ($('#automation-form').length === 0 || $('#conditions-section').length === 0) return;
  (function() {
    'use strict';
    var conditionCategories = {
      'severity_scoring': { 
        label: 'Severity & scoring', 
        conditions: ['cvss_gte', 'epss_gte'] 
      },
      'threat_context': { 
        label: 'Threat context', 
        conditions: ['kev_present'] 
      },
      'targeting_filters': { 
        label: 'Targeting filters', 
        conditions: ['vendor_equals', 'product_equals']
      },
      'project_state': { 
        label: 'Project state', 
        conditions: ['cve_newer_than', 'cve_unassigned', 'cve_status'] 
      }
    };
        
    var triggerCategories = {
      'project_lifecycle': { 
        label: 'Project lifecycle', 
        triggers: ['cve_enters_project'] 
      },
      'scoring_changes': { 
        label: 'Scoring changes', 
        triggers: ['cvss_increased', 'cvss_decreased', 'epss_increased', 'epss_decreased'] 
      },
      'threat_intelligence': { 
        label: 'Threat intelligence', 
        triggers: ['kev_added'] 
      },
      'affected_components': { 
        label: 'Affected components', 
        triggers: ['new_vendor', 'new_product'] 
      },
      'content_updates': { 
        label: 'Content updates', 
        triggers: ['description_changed', 'title_changed', 'new_reference', 'new_weakness'] 
      }
    };
    
    var triggerTypes = {
      cve_enters_project: { 
        label: 'A CVE enters this project' 
      },
      cvss_increased: { 
        label: 'The CVSS score increases' 
      },
      cvss_decreased: { 
        label: 'The CVSS score decreases' 
      },
      epss_increased: { 
        label: 'The EPSS score increases' 
      },
      epss_decreased: { 
        label: 'The EPSS score decreases' 
      },
      kev_added: { 
        label: 'The CVE is added to the CISA KEV catalog' 
      },
      new_vendor: { 
        label: 'A new affected vendor is added' 
      },
      new_product: { 
        label: 'A new affected product is added' 
      },
      description_changed: { 
        label: 'The description changes' 
      },
      title_changed: { 
        label: 'The title changes' 
      },
      new_reference: { 
        label: 'A new reference is added' 
      },
      new_weakness: { 
        label: 'A new weakness is added' 
      }
    };
    
    var conditionTypes = {
      cvss_gte: { 
        label: 'The CVSS {version} score is greater than or equal to {value}', 
        input: 'cvss_composite', 
        versions: ['v4.0', 'v3.1', 'v3.0', 'v2.0'], 
        min: 0, 
        max: 10, 
        step: 0.1 
      },
      epss_gte: { 
        label: 'The EPSS score is greater than or equal to {value}', 
        input: 'number', 
        min: 0, 
        max: 1, 
        step: 0.001 
      },
      kev_present: { 
        label: 'The CVE is listed in the CISA KEV catalog', 
        input: 'boolean' 
      },
      vendor_equals: { 
        label: 'The vendor matches {value}', 
        input: 'text', 
        placeholder: 'e.g., apache' 
      },
      product_equals: { 
        label: 'The product matches {value}', 
        input: 'text', 
        placeholder: 'e.g., httpd' 
      },
      cve_newer_than: { 
        label: 'The CVE was published less than {value} days ago', 
        input: 'number', 
        min: 0, 
        max: 36500, 
        step: 1 
      },
      cve_unassigned: { 
        label: 'The CVE is unassigned', 
        input: 'boolean' 
      },
      cve_status: { 
        label: 'The CVE status is {status}', 
        input: 'select', 
        options: 'statuses' 
      }
    };
    
    var allActionTypes = {
      send_notification: { 
        label: 'Send a notification using {notification}', 
        input: 'select', 
        options: 'notifications' 
      },
      assign_user: { 
        label: 'Assign the CVE to the user {user}', 
        input: 'select', 
        options: 'users' 
      },
      change_status: {
        label: 'Change the CVE status to {status}',
        input: 'select',
        options: 'statuses'
      }
    };
    
    var actionTypes = {};

    // Stored configuration values are user-controlled and concatenated into HTML
    function escapeHtml(value) {
      return String(value).replace(/[&<>"']/g, function(c) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
      });
    }

    actionTypes.send_notification = allActionTypes.send_notification;
    if (typeof automationTriggerType === 'undefined' || automationTriggerType !== 'report') {
      actionTypes.assign_user = allActionTypes.assign_user;
      actionTypes.change_status = allActionTypes.change_status;
    }
    
    function populateConditionDropdown($select) {
      $select.empty();
      $select.append($('<option>', { value: '', text: '' }));
      Object.keys(conditionCategories).forEach(function(categoryKey) {
        var category = conditionCategories[categoryKey];
        var optgroup = $('<optgroup>', { label: category.label });
        category.conditions.forEach(function(type) {
          var conditionDef = conditionTypes[type];
          if (conditionDef) optgroup.append($('<option>', { value: type, text: conditionDef.label }));
        });
        $select.append(optgroup);
      });
    }
    function populateTriggerDropdown() {
      var $select = $('#add-trigger-dropdown');
      if (!$select.length) return;
      $select.empty();
      $select.append($('<option>', { value: '', text: '' }));
      Object.keys(triggerCategories).forEach(function(categoryKey) {
        var category = triggerCategories[categoryKey];
        var optgroup = $('<optgroup>', { label: category.label });
        category.triggers.forEach(function(type) {
          var triggerDef = triggerTypes[type];
          if (triggerDef) optgroup.append($('<option>', { value: type, text: triggerDef.label }));
        });
        $select.append(optgroup);
      });
    }
    function addTriggerUI(type) {
      var triggerDef = triggerTypes[type];
      if (!triggerDef) return;
      if ($('#triggers-container .trigger-item[data-type="' + type + '"]').length) return;
      var html = '<div class="trigger-item condition-item" data-type="' + type + '"><div class="trigger-item-content condition-item-content"><span class="condition-item-label">' + triggerDef.label + '</span></div><button type="button" class="remove-btn remove-trigger" title="Remove event"><i class="fa fa-trash"></i></button></div>';
      $('#triggers-container').append(html);
      updateConfigurationJSON();
    }
    var $firstGroup = $('#conditions-section .condition-group').first();
    populateConditionDropdown($firstGroup.find('.add-condition-dropdown'));
    if ($('#when-section').length) {
      populateTriggerDropdown();
      $('#add-trigger-dropdown').select2({ allowClear: false, placeholder: 'Add event...', minimumResultsForSearch: Infinity });
      $('#add-trigger-dropdown').val(null).trigger('change');
    }
    $firstGroup.find('.add-condition-dropdown').select2({ allowClear: false, placeholder: 'Add optional filter...', minimumResultsForSearch: Infinity });
    $firstGroup.find('.add-condition-dropdown').val(null).trigger('change');
    var actionDropdown = $('#add-action-dropdown');
    actionDropdown.empty();
    actionDropdown.append($('<option>', { value: '', text: '' }));
    Object.keys(actionTypes).forEach(function(type) {
      var actionDef = actionTypes[type];
      if (actionDef) actionDropdown.append($('<option>', { value: type, text: actionDef.label }));
    });
    actionDropdown.select2({ allowClear: false, placeholder: 'Add action...', minimumResultsForSearch: Infinity });
    actionDropdown.val(null).trigger('change');
    var frequencySelect = $('#id_frequency');
    if (frequencySelect.length) {
      frequencySelect.select2({ allowClear: false, minimumResultsForSearch: Infinity });
      var weekdayContainer = $('#weekly-day-container');
      var weekdaySelect = $('#id_schedule_weekday');
      if (weekdaySelect.length) {
        weekdaySelect.select2({ allowClear: false, minimumResultsForSearch: Infinity, width: '140px' });
      }
      function syncWeeklyScheduleFields() {
        if (!weekdayContainer.length) return;
        if (frequencySelect.val() === 'weekly') {
          weekdayContainer.show();
          if (weekdaySelect.length && !weekdaySelect.val()) {
            weekdaySelect.val('monday').trigger('change');
          }
        } else {
          weekdayContainer.hide();
        }
      }
      frequencySelect.on('change', syncWeeklyScheduleFields);
      syncWeeklyScheduleFields();
    }
    $(document).on('select2:select', '.add-condition-dropdown', function(e) {
      var type = e.params.data.id;
      if (type) {
        var $group = $(this).closest('.condition-group');
        addConditionUI(type, undefined, $group);
        $(this).val(null).trigger('change');
      }
    });
    actionDropdown.on('select2:select', function(e) {
      var type = e.params.data.id;
      if (type) { addActionUI(type); actionDropdown.val(null).trigger('change'); }
    });
    $(document).on('select2:select', '#add-trigger-dropdown', function(e) {
      var type = e.params.data.id;
      if (type) { addTriggerUI(type); $(this).val(null).trigger('change'); }
    });
    $(document).on('click', '.remove-trigger', function() {
      $(this).closest('.trigger-item').remove();
      updateConfigurationJSON();
    });
    $('#conditions-section .condition-value.select2').select2({ allowClear: false });
    $('#actions-container .action-value.select2').select2({ allowClear: false });
    $(document).on('click', '.remove-condition', function() { $(this).closest('.condition-item').remove(); updateConfigurationJSON(); });
    $('#add-or-group-btn').on('click', function() { addOrGroup(); });
    $(document).on('click', '.btn-remove-or-group', function() {
      var $sectionToRemove = $(this).closest('.automation-section');
      $('#add-or-group-btn').appendTo($('#conditions-section .automation-section').not($sectionToRemove).last());
      $sectionToRemove.remove();
      updateConfigurationJSON();
    });
    $(document).on('click', '.remove-action', function() { $(this).closest('.action-item').remove(); updateActionDropdown(); updateConfigurationJSON(); });
    $('#automation-form').on('submit', function(e) {
      updateConfigurationJSON();
      var $errors = $('#automation-config-errors');
      if (!$errors.length) return;
      $errors.hide().empty();
      var missing = [];
      if (typeof automationTriggerType !== 'undefined' && automationTriggerType === 'alert') {
        if ($('#triggers-container .trigger-item').length === 0) {
          missing.push('You must add at least one event.');
        }
        if ($('#actions-container .action-item').length === 0) {
          missing.push('You must add at least one action.');
        }
      }
      $('.condition-item input.condition-value[type="number"]').each(function() {
        if (!Number.isFinite(parseFloat($(this).val()))) {
          missing.push('Each numeric condition must have a valid score.');
          return false;
        }
      });
      if (missing.length) {
        e.preventDefault();
        $errors.html(missing.join('<br>')).show();
        $('html, body').animate({ scrollTop: $errors.offset().top - 80 }, 200);
      }
    });
    $(document).on('change', '.condition-value, .condition-version', function() { updateConfigurationJSON(); });
    $(document).on('change', '.action-value', function() { updateConfigurationJSON(); });
    updateActionDropdown();

    function addConditionUI(type, value, $group) {
      var conditionDef = conditionTypes[type];
      if (!conditionDef) return;
      if (!$group || !$group.length) $group = $('#conditions-section .condition-group').first();
      var $container = $group.find('.group-conditions');
      var parsedValue = value;
      if (typeof value === 'string' && value.startsWith('{')) { try { parsedValue = JSON.parse(value); } catch(e) { parsedValue = value; } }
      if (typeof parsedValue !== 'object' || parsedValue === null || Array.isArray(parsedValue)) {
        parsedValue = type === 'cve_status' ? { status: parsedValue } : { value: parsedValue };
      }
      var html = '<div class="condition-item" data-type="' + type + '"><div class="condition-item-content"><span class="condition-item-label">';
      var labelParts = conditionDef.label.split(/\{(\w+)\}/);
      for (var i = 0; i < labelParts.length; i++) {
        if (i % 2 === 0) html += labelParts[i];
        else {
          var placeholder = labelParts[i];
          if (placeholder === 'version' && conditionDef.input === 'cvss_composite') {
            html += '<select class="form-control condition-version select2" style="display:inline-block;width:120px;margin:0 5px;" required>';
            (conditionDef.versions || []).forEach(function(version) {
              html += '<option value="' + version + '"' + (parsedValue.version === version ? ' selected' : '') + '>' + version + '</option>';
            });
            html += '</select>';
          } else if (placeholder === 'status' && conditionDef.input === 'select') {
            html += '<select class="form-control condition-value select2" style="display:inline-block;width:200px;margin:0 5px;" required><option value="">Select...</option>';
            if (typeof automationOptions !== 'undefined' && automationOptions[conditionDef.options])
              automationOptions[conditionDef.options].forEach(function(option) {
                html += '<option value="' + escapeHtml(option.id) + '"' + (parsedValue.status && parsedValue.status === option.id ? ' selected' : '') + '>' + escapeHtml(option.name) + '</option>';
              });
            html += '</select>';
          } else if (placeholder === 'value') {
            if (conditionDef.input === 'cvss_composite') {
              html += '<input type="number" class="form-control condition-value" style="display:inline-block;width:80px;margin:0 5px;" min="' + (conditionDef.min || 0) + '" max="' + (conditionDef.max || 10) + '" step="' + (conditionDef.step || 0.1) + '" value="' + escapeHtml(parsedValue.value != null ? parsedValue.value : conditionDef.min || 0) + '" required>';
            } else if (conditionDef.input === 'number') {
              html += '<input type="number" class="form-control condition-value" style="display:inline-block;width:80px;margin:0 5px;" min="' + (conditionDef.min || 0) + '" max="' + (conditionDef.max || 10) + '" step="' + (conditionDef.step || 0.1) + '" value="' + escapeHtml(parsedValue.value != null ? parsedValue.value : conditionDef.min || 0) + '" required>';
            } else if (conditionDef.input === 'text') {
              html += '<input type="text" class="form-control condition-value" style="display:inline-block;width:200px;margin:0 5px;" placeholder="' + (conditionDef.placeholder || '') + '" value="' + escapeHtml(parsedValue.value || '') + '" required>';
            } else if (conditionDef.input === 'select') {
              html += '<select class="form-control condition-value select2" style="display:inline-block;width:200px;margin:0 5px;" required><option value="">Select...</option>';
              if (typeof automationOptions !== 'undefined' && automationOptions[conditionDef.options])
                automationOptions[conditionDef.options].forEach(function(option) {
                  html += '<option value="' + escapeHtml(option.id) + '"' + (parsedValue.value && parsedValue.value === option.id ? ' selected' : '') + '>' + escapeHtml(option.name) + '</option>';
                });
              html += '</select>';
            }
          }
        }
      }
      html += '</span>';
      if (conditionDef.input === 'boolean') html += '<input type="hidden" class="condition-value" value="true">';
      html += '</div><button type="button" class="remove-btn remove-condition" title="Remove condition"><i class="fa fa-trash"></i></button></div>';
      $container.append(html);
      var $new = $container.find('.condition-item').last();
      $new.find('select.condition-value.select2, select.condition-version.select2').select2({ allowClear: false });
      $new.find('.condition-value, .condition-version').on('change', function() { updateConfigurationJSON(); });
      updateConfigurationJSON();
    }
    function addOrGroup() {
      var template = document.getElementById('condition-group-or-template');
      if (!template || !template.content) return;
      var $newGroup = $(template.content.cloneNode(true));
      var idx = $('#conditions-section .condition-group').length;
      $newGroup.attr('data-group-index', idx);
      $newGroup.find('.add-condition-dropdown').attr('data-group-index', idx);
      $('#condition-groups-container').append($newGroup);
      // After append, fragment is empty; get the newly added group from the DOM
      var $addedGroup = $('#condition-groups-container .condition-group').last();
      var $dropdown = $addedGroup.find('.add-condition-dropdown');
      populateConditionDropdown($dropdown);
      $dropdown.select2({ allowClear: false, placeholder: 'Add optional filter...', minimumResultsForSearch: Infinity });
      $dropdown.val(null).trigger('change');
      $('#add-or-group-btn').appendTo($('#condition-groups-container .automation-section').last());
      updateConfigurationJSON();
    }
    function addActionUI(type, value) {
      var actionDef = actionTypes[type];
      if (!actionDef) return;
      var html = '<div class="action-item" data-type="' + type + '"><div class="action-item-content"><span class="action-item-label">';
      var labelParts = actionDef.label.split(/\{(\w+)\}/);
      for (var i = 0; i < labelParts.length; i++) {
        if (i % 2 === 0) html += labelParts[i];
        else if (actionDef.input === 'select') {
          html += '<select class="form-control action-value select2" style="display:inline-block;width:200px;margin:0 5px;" required><option value="">Select...</option>';
          if (typeof automationOptions !== 'undefined' && automationOptions[actionDef.options])
            automationOptions[actionDef.options].forEach(function(option) {
              html += '<option value="' + escapeHtml(option.id) + '"' + (value && value === option.id ? ' selected' : '') + '>' + escapeHtml(option.name) + '</option>';
            });
          html += '</select>';
        }
      }
      html += '</span>';
      if (actionDef.input === 'boolean') {
        html += '<input type="hidden" class="action-value" value="true">';
      }
      html += '</div><button type="button" class="remove-btn remove-action" title="Remove action"><i class="fa fa-trash"></i></button></div>';
      $('#actions-container').append(html);
      $('#actions-container .action-item').last().find('select.action-value.select2').select2({ allowClear: false });
      $('#actions-container .action-item').last().find('.action-value').on('change', function() { updateConfigurationJSON(); });
      updateActionDropdown();
      updateConfigurationJSON();
    }
    function updateActionDropdown() {
      var used = [];
      $('.action-item').each(function() { var t = $(this).data('type'); if (t) used.push(t); });
      $('#add-action-dropdown').find('option').each(function() {
        var type = $(this).val();
        if (!type) return;
        $(this).prop('disabled', (type === 'assign_user' || type === 'change_status') && used.indexOf(type) !== -1);
      });
    }
    function parseNumericConditionValue(raw) {
      var parsed = parseFloat(raw);
      return Number.isFinite(parsed) ? parsed : undefined;
    }
    function updateConfigurationJSON() {
      var conditionChildren = [], actions = [];
      $('#conditions-section .condition-group').each(function() {
        var groupConditions = [];
        $(this).find('.group-conditions .condition-item').each(function() {
          var type = $(this).data('type'), conditionDef = conditionTypes[type];
          var valueInput = $(this).find('.condition-value'), versionInput = $(this).find('.condition-version'), value;
          if (conditionDef && conditionDef.input === 'cvss_composite') {
            var version = versionInput.val(), val = parseNumericConditionValue(valueInput.val());
            if (version && val !== undefined) value = { version: version, value: val };
          } else if (conditionDef && type === 'cve_status') { var sv = valueInput.val(); if (sv) value = sv; }
          else if (valueInput.attr('type') === 'hidden') value = valueInput.val() === 'true';
          else if (valueInput.attr('type') === 'number') value = parseNumericConditionValue(valueInput.val());
          else value = valueInput.val();
          if (value !== null && value !== undefined && value !== '') groupConditions.push({ type: type, value: value });
        });
        conditionChildren.push({ operator: 'AND', children: groupConditions });
      });
      $('.action-item').each(function() {
        var type = $(this).data('type'), value = $(this).find('.action-value').val();
        if (value) {
          var actionEntry = { type: type, value: value };
          if (type === 'assign_user') {
            var userOpt = (automationOptions.users || []).find(function(u) { return u.id === value; });
            if (userOpt) actionEntry.username = userOpt.name;
          } else if (type === 'send_notification') {
            var notifOpt = (automationOptions.notifications || []).find(function(n) { return n.id === value; });
            if (notifOpt) actionEntry.notification_name = notifOpt.name;
          } else if (type === 'change_status') {
            var statusOpt = (automationOptions.statuses || []).find(function(s) { return s.id === value; });
            if (statusOpt) actionEntry.label = statusOpt.name;
          }
          actions.push(actionEntry);
        }
      });
      if (typeof automationTriggerType !== 'undefined' && automationTriggerType === 'report') {
        var hasGenerateReport = actions.some(function(a) { return a.type === 'generate_report'; });
        if (!hasGenerateReport) {
          actions.unshift({ type: 'generate_report', value: true });
        }
      }
      var conditionsTree = { operator: 'OR', children: conditionChildren };
      var config = { conditions: conditionsTree, actions: actions };
      if ($('#when-section').length) {
        var triggers = [];
        $('#triggers-container .trigger-item').each(function() {
          var type = $(this).data('type');
          if (type) triggers.push(type);
        });
        config.triggers = triggers;
      }
      $('#id_configuration_json').val(JSON.stringify(config));
    }
    if (typeof automationData !== 'undefined') {
      if ($('#when-section').length && automationData.triggers && Array.isArray(automationData.triggers)) {
        automationData.triggers.forEach(function(type) { addTriggerUI(type); });
      }
      var condTree = automationData.conditions;
      var allowedConditionTypes = [];
      Object.keys(conditionCategories).forEach(function(k) {
        conditionCategories[k].conditions.forEach(function(t) { allowedConditionTypes.push(t); });
      });
      if (condTree && condTree.operator === 'OR' && Array.isArray(condTree.children)) {
        var $groups = $('#conditions-section .condition-group');
        condTree.children.forEach(function(child, idx) {
          var $group = $groups.eq(idx);
          if (!$group.length) {
            addOrGroup();
            $groups = $('#conditions-section .condition-group');
            $group = $groups.eq(idx);
          }
          var conditionsToAdd = child.operator === 'AND' && Array.isArray(child.children) ? child.children : (child.type ? [child] : []);
          conditionsToAdd.forEach(function(condition) {
            var type = condition.type, value = condition.value;
            if (allowedConditionTypes.indexOf(type) === -1) return;
            if (type === 'cvss20_gte') { type = 'cvss_gte'; value = { version: 'v2.0', value: value }; }
            else if (type === 'cvss31_gte') { type = 'cvss_gte'; value = { version: 'v3.1', value: value }; }
            else if (type === 'cvss40_gte') { type = 'cvss_gte'; value = { version: 'v4.0', value: value }; }
            else if (type === 'cvss20_increased') { type = 'cvss_increased'; value = { version: 'v2.0' }; }
            else if (type === 'cvss30_increased') { type = 'cvss_increased'; value = { version: 'v3.0' }; }
            else if (type === 'cvss40_increased_by') { type = 'cvss_increased_by'; value = { version: 'v4.0', value: value }; }
            addConditionUI(type, value, $group);
          });
        });
      }
      if (automationData.actions && Array.isArray(automationData.actions)) {
        automationData.actions.forEach(function(action) {
          if (action.type === 'generate_report') return;
          addActionUI(action.type, action.value);
        });
      }
    }

  })();
});

/* ── Automation execution drawer ─────────────────────────────────────────── */
window.AutomationDrawer = (function () {
  var drawerChartInstances = [];

  function initImpactCharts(container) {
    var scriptEl = container.querySelector('#drawer-impact-chart-data');
    if (!scriptEl || typeof Chart === 'undefined') return;
    var data;
    try { data = JSON.parse(scriptEl.textContent); } catch (e) { return; }
    if (!data) return;

    var cvssCanvas = container.querySelector('#drawer-cvss-distribution-chart');
    if (cvssCanvas && data.cvss_distribution) {
      var dist = data.cvss_distribution;
      var cvssLabels = ['Critical', 'High', 'Medium', 'Low'];
      var cvssValues = [dist.Critical || 0, dist.High || 0, dist.Medium || 0, dist.Low || 0];
      var cvssColors = ['rgb(5,3,45)', 'rgb(50,39,151)', 'rgb(56,117,203)', 'rgb(16,202,249)'];
      drawerChartInstances.push(new Chart(cvssCanvas.getContext('2d'), {
        type: 'bar',
        data: { labels: cvssLabels, datasets: [{ data: cvssValues, backgroundColor: cvssColors, borderWidth: 0 }] },
        options: {
          indexAxis: 'y', responsive: true, maintainAspectRatio: true,
          plugins: { legend: { display: false }, tooltip: { enabled: true } },
          scales: {
            x: { beginAtZero: true, max: Math.max(1, Math.max.apply(null, cvssValues) + 1), ticks: { stepSize: 1, font: { size: 9 }, maxTicksLimit: 6 } },
            y: { ticks: { font: { size: 10 } } }
          }
        }
      }));
    }

    var epssCanvas = container.querySelector('#drawer-epss-distribution-chart');
    if (epssCanvas && data.epss_distribution) {
      var ed = data.epss_distribution;
      var epssLabels = ['>0.9', '0.7-0.9', '<0.7'];
      var epssValues = [ed.high || 0, ed.medium || 0, ed.low || 0];
      var epssColors = ['rgb(180,60,60)', 'rgb(230,160,50)', 'rgb(70,140,200)'];
      if (epssValues.some(function (v) { return v > 0; })) {
        drawerChartInstances.push(new Chart(epssCanvas.getContext('2d'), {
          type: 'bar',
          data: { labels: epssLabels, datasets: [{ data: epssValues, backgroundColor: epssColors, borderWidth: 0 }] },
          options: {
            indexAxis: 'y', responsive: true, maintainAspectRatio: true,
            plugins: { legend: { display: false }, tooltip: { enabled: true } },
            scales: {
              x: { beginAtZero: true, max: Math.max(1, Math.max.apply(null, epssValues) + 1), ticks: { stepSize: 1, font: { size: 9 }, maxTicksLimit: 6 } },
              y: { ticks: { font: { size: 10 } } }
            }
          }
        }));
      }
    }

    var kevCanvas = container.querySelector('#drawer-kev-donut-chart');
    if (kevCanvas && typeof data.kev_percent === 'number') {
      var kevPct = Math.min(100, Math.max(0, data.kev_percent));
      drawerChartInstances.push(new Chart(kevCanvas.getContext('2d'), {
        type: 'doughnut',
        data: {
          labels: ['In KEV', 'Other'],
          datasets: [{ data: [kevPct, 100 - kevPct], backgroundColor: ['rgb(34,197,94)', 'rgb(229,231,235)'], borderWidth: 0 }]
        },
        options: {
          cutout: '58%', responsive: true, maintainAspectRatio: true,
          plugins: { legend: { display: false }, tooltip: { enabled: false } }
        },
        plugins: [{
          afterDraw: function (chart) {
            var ctx = chart.ctx, w = chart.width, h = chart.height;
            var pct = chart.data.datasets[0].data[0];
            ctx.save();
            ctx.font = '600 12px sans-serif';
            ctx.fillStyle = '#374151';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(pct + '%', w / 2, h / 2);
            ctx.restore();
          }
        }]
      }));
    }

    var vendorsCanvas = container.querySelector('#drawer-vendors-chart');
    if (vendorsCanvas && data.top_vendors_products && data.top_vendors_products.length > 0) {
      var vLabels = data.top_vendors_products.map(function (v) { return v.name; });
      var vValues = data.top_vendors_products.map(function (v) { return v.count; });
      var vColors = ['rgb(50,39,151)', 'rgb(56,117,203)', 'rgb(16,202,249)', 'rgb(100,180,180)', 'rgb(180,120,80)'];
      drawerChartInstances.push(new Chart(vendorsCanvas.getContext('2d'), {
        type: 'bar',
        data: { labels: vLabels, datasets: [{ data: vValues, backgroundColor: vColors.slice(0, vLabels.length), borderWidth: 0 }] },
        options: {
          indexAxis: 'y', responsive: true, maintainAspectRatio: true,
          plugins: { legend: { display: false }, tooltip: { enabled: true } },
          scales: {
            x: { beginAtZero: true, max: Math.max(1, Math.max.apply(null, vValues) + 1), ticks: { stepSize: 1, font: { size: 9 }, maxTicksLimit: 6 } },
            y: { ticks: { font: { size: 10 } } }
          }
        }
      }));
    }
  }

  function initDrawerNav(container) {
    var content = container.querySelector('.drawer-content');
    var navItems = container.querySelectorAll('.drawer-nav-item');
    if (!content || !navItems.length) return;

    navItems.forEach(function (a) {
      a.addEventListener('click', function (e) {
        e.preventDefault();
        var id = this.getAttribute('data-section');
        var section = container.querySelector('#' + id);
        if (section) {
          content.scrollTop = section.offsetTop - content.offsetTop;
          navItems.forEach(function (n) { n.classList.remove('active'); });
          this.classList.add('active');
          section.classList.remove('highlight-from-menu');
          section.offsetHeight; // force reflow
          section.classList.add('highlight-from-menu');
          setTimeout(function () { section.classList.remove('highlight-from-menu'); }, 1500);
        }
      });
    });

    content.addEventListener('scroll', function () {
      var top = content.scrollTop;
      var activeId = null;
      container.querySelectorAll('.drawer-section').forEach(function (s) {
        if (s.offsetTop - content.offsetTop <= top + 60) activeId = s.id;
      });
      navItems.forEach(function (n) {
        n.classList.toggle('active', n.getAttribute('data-section') === activeId);
      });
    });
  }

  var DRAWER_URL_PLACEHOLDER = '00000000-0000-0000-0000-000000000000';

  function init(drawerUrlTemplate) {
    var overlay = document.getElementById('automation-drawer-overlay');
    var drawer  = document.getElementById('automation-drawer');
    var body    = document.getElementById('automation-drawer-body');
    if (!overlay || !drawer || !body) return;

    function openDrawer(executionId) {
      drawerChartInstances.forEach(function (ch) { if (ch) ch.destroy(); });
      drawerChartInstances = [];
      body.innerHTML = '<p class="text-muted">Loading...</p>';
      overlay.setAttribute('aria-hidden', 'false');
      drawer.setAttribute('aria-hidden', 'false');
      overlay.classList.add('open');
      drawer.classList.add('open');
      fetch(drawerUrlTemplate.replace(DRAWER_URL_PLACEHOLDER, executionId))
        .then(function (r) { return r.text(); })
        .then(function (html) {
          body.innerHTML = html;
          initDrawerNav(body);
          initImpactCharts(body);
        })
        .catch(function () {
          body.innerHTML = '<p class="text-danger">Failed to load execution details.</p>';
        });
    }

    function closeDrawer() {
      overlay.classList.remove('open');
      drawer.classList.remove('open');
      overlay.setAttribute('aria-hidden', 'true');
      drawer.setAttribute('aria-hidden', 'true');
    }

    overlay.addEventListener('click', closeDrawer);
    var closeBtn = drawer.querySelector('.automation-drawer-close');
    if (closeBtn) closeBtn.addEventListener('click', closeDrawer);

    document.querySelectorAll('.automation-execution-row').forEach(function (row) {
      row.addEventListener('click', function () {
        var executionId = this.getAttribute('data-execution-id');
        if (executionId) openDrawer(executionId);
      });
    });
  }

  return { init: init };
}());

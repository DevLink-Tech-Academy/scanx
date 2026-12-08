class ReportsController < ApplicationController
  def constantize_forms
    klass = params[:type].constantize # expect-finding: rb.unsafe-reflection  covers: constantize / safe_constantize
    other = "#{params[:kind]}Report".safe_constantize # expect-finding: rb.unsafe-reflection  covers: constantize / safe_constantize
    [klass, other]
  end

  def const_get_forms
    Object.const_get(params[:type]) # expect-finding: rb.unsafe-reflection  covers: const_get
    Reports.const_get("#{params[:kind]}Report") # expect-finding: rb.unsafe-reflection  covers: const_get
  end

  def send_forms
    report = Report.find(1)
    report.send(params[:action_name]) # expect-finding: rb.unsafe-reflection  covers: send / public_send / __send__ / try
    report.public_send(params[:m], 1) # expect-finding: rb.unsafe-reflection  covers: send / public_send / __send__ / try
    report.__send__("export_#{params[:fmt]}") # expect-finding: rb.unsafe-reflection  covers: send / public_send / __send__ / try
    report.try(params[:attr]) # expect-finding: rb.unsafe-reflection  covers: send / public_send / __send__ / try
    send(params[:helper]) # expect-finding: rb.unsafe-reflection  covers: send / public_send / __send__ / try
  end

  def method_forms
    Report.new.method(params[:m]).call # expect-finding: rb.unsafe-reflection  covers: method
  end

  def ivar_forms
    report = Report.new
    report.instance_variable_get("@#{params[:name]}") # expect-finding: rb.unsafe-reflection  covers: instance_variable_get / instance_variable_set
    report.instance_variable_set(params[:name], 1) # expect-finding: rb.unsafe-reflection  covers: instance_variable_get / instance_variable_set
  end

  # Hardened: fixed names; request data only as an argument.
  def safe
    report = Report.new
    "Report".constantize
    Object.const_get(:Report)
    report.send(:export, params[:fmt])
    report.public_send(:title=, params[:title])
    report.try(:name)
    report.method(:export)
    report.instance_variable_get(:@title)
    report.instance_variable_set(:@title, params[:title])
  end

  # Review S5: Socket#send sends data; it does not dispatch a method.
  def socket_send
    sock = UDPSocket.new
    sock.send(params[:msg], 0, "127.0.0.1", 9000)
    @socket.send(params[:msg], 0)
  end
end

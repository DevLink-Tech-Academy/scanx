class CalcController < ApplicationController
  def evaluate
    expr = params[:expr]
    eval(expr) # expect-finding: rb.code-injection  covers: eval
    Kernel.eval("1 + #{expr}") # expect-finding: rb.code-injection  covers: eval
    binding.eval(expr) # expect-finding: rb.code-injection  covers: eval
  end

  def metaprogramming
    code = params[:code]
    User.class_eval(code) # expect-finding: rb.code-injection  covers: class_eval / instance_eval / module_eval
    user.instance_eval(code) # expect-finding: rb.code-injection  covers: class_eval / instance_eval / module_eval
    Reports.module_eval("def run; #{code}; end") # expect-finding: rb.code-injection  covers: class_eval / instance_eval / module_eval
    instance_eval(code) # expect-finding: rb.code-injection  covers: class_eval / instance_eval / module_eval
  end

  def iseq
    RubyVM::InstructionSequence.compile(params[:code]).eval # expect-finding: rb.code-injection  covers: RubyVM::InstructionSequence
    RubyVM::InstructionSequence.compile("1 + 1").eval
  end

  # Hardened: literal code, block forms, numeric data.
  def safe
    eval("1 + 1")
    eval("1 + #{params[:n].to_i}")
    User.class_eval { attr_accessor :nickname }
    user.instance_eval { @name }
    Reports.module_eval("def run; :ok; end")
  end
end

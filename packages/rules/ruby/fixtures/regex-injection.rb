class FilterController < ApplicationController
  def regexp_new
    re = Regexp.new(params[:pattern]) # expect-finding: rb.regex-injection  covers: Regexp.new / Regexp.union
    Regexp.union(params[:a], "b") # expect-finding: rb.regex-injection  covers: Regexp.new / Regexp.union
    re
  end

  def regexp_literal
    q = params[:q]
    names.grep(/^#{q}/) # expect-finding: rb.regex-injection  covers: interpolated regex literal
    names.select { |n| n =~ %r{#{q}$}i } # expect-finding: rb.regex-injection  covers: interpolated regex literal
  end

  # Hardened: escaped input, fixed patterns, request data as the subject only.
  def safe
    q = params[:q]
    Regexp.new(Regexp.escape(params[:pattern]))
    Regexp.union(Regexp.quote(q), "b")
    names.grep(/^#{Regexp.escape(q)}/)
    q =~ /\A[a-z]+\z/
    q.match(/^\d+$/)
    names.grep(/^admin/)
  end
end
